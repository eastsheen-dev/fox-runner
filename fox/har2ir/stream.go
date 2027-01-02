// Package har2ir converts offline HAR captures to a sanitized, deterministic
// description of HTTP flows. It never replays traffic or executes case code.
package har2ir

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"unicode/utf8"
)

// Limit the *encoded* token before json.Decoder can grow its internal buffer.
// A Reader over the original file is essential here: even json.RawMessage
// would allocate the entire largest multipart string.
const maxString = 256 << 10

type compactReader struct {
	in      *bufio.Reader
	pending []byte
	scratch []byte
	quoted  bool
	auth    string
}

func (r *compactReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.quoted {
			r.quoted = false
			b, err := r.stringToken()
			if err != nil {
				return 0, err
			}
			r.pending = b
		} else {
			b, err := r.in.ReadSlice('"')
			if err == nil {
				r.quoted = true
				b = b[:len(b)-1]
			} else if err != bufio.ErrBufferFull && len(b) == 0 {
				return 0, err
			}
			r.pending = b
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func peekDecodedJSONPrefix(encodedWithoutOpenQuote []byte, limit int) []byte {
	sample := encodedWithoutOpenQuote
	if maxEnc := limit * 6; len(sample) > maxEnc {
		sample = sample[:maxEnc]
	}
	out := make([]byte, limit)
	br := &bodyReader{prefix: sample}
	total := 0
	for total < limit {
		n, err := br.Read(out[total:])
		total += n
		if err != nil || n == 0 {
			break
		}
	}
	return out[:total]
}

func hasStructuredTextPrefix(b []byte) bool {
	if bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}) {
		b = b[3:]
	}
	b = bytes.TrimLeft(b, " \t\r\n")
	if len(b) == 0 {
		return false
	}
	if b[0] == '{' || b[0] == '[' || b[0] == '<' {
		return true
	}
	if bytes.HasPrefix(b, []byte("--")) {
		lower := bytes.ToLower(b)
		if bytes.Contains(lower, []byte("content-disposition:")) || bytes.Contains(lower, []byte("content-type:")) || bytes.Contains(lower, []byte("form-data;")) {
			return true
		}
	}
	return false
}

func inspectOversizedPrefix(encodedWithoutOpenQuote []byte) (textPrefix, base64TextPrefix bool) {
	head := peekDecodedJSONPrefix(encodedWithoutOpenQuote, 512)
	textPrefix = hasStructuredTextPrefix(head)
	var b64Buf [256]byte
	n := 0
	for _, c := range head {
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		b64Buf[n] = c
		n++
		if n == len(b64Buf) {
			break
		}
	}
	if aligned := (n / 4) * 4; aligned >= 4 {
		if dec, err := base64.StdEncoding.DecodeString(string(b64Buf[:aligned])); err == nil && hasStructuredTextPrefix(dec) {
			base64TextPrefix = true
		}
	}
	return textPrefix, base64TextPrefix
}

func hasLeadingMultipartHeader(decoded []byte) bool {
	if !bytes.HasPrefix(decoded, []byte("--")) {
		return false
	}
	nl := bytes.IndexByte(decoded, '\n')
	if nl < 0 {
		return false
	}
	b := bytes.TrimRight(decoded[2:nl], "\r \t")
	if len(b) == 0 || len(b) > 256 || b[0] == ' ' || b[0] == '\t' || len(bytes.Trim(b, "-")) == 0 || bytes.HasSuffix(b, []byte("--")) {
		return false
	}
	lower := bytes.ToLower(decoded[nl+1:])
	return bytes.Contains(lower, []byte("content-disposition:")) || bytes.Contains(lower, []byte("content-type:"))
}

func (r *compactReader) stringToken() ([]byte, error) {
	buf := append(r.scratch[:0], '"')
	escaped := false
	tooLarge := false
	for {
		c, err := r.in.ReadByte()
		if err != nil {
			return nil, io.ErrUnexpectedEOF
		}
		if !escaped && c == '"' {
			r.scratch = buf
			if tooLarge {
				// Preserve the omission until we know whether this was an
				// opaque binary response or input needed for secret discovery.
				tp, bp := inspectOversizedPrefix(buf[1:])
				return json.Marshal(parts{
					Auth:             r.auth,
					Oversized:        true,
					TextPrefix:       tp,
					Base64TextPrefix: bp,
				})
			}
			return append(buf, '"'), nil
		}
		if len(buf) <= maxString {
			buf = append(buf, c)
		} else {
			tooLarge = true
		}
		escaped = !escaped && c == '\\'
		if len(buf) == 512 && hasLeadingMultipartHeader(peekDecodedJSONPrefix(buf[1:], 512)) {
			// Replay only the lookahead, then unescape the remaining bytes directly
			// into the MIME parser. Drain the epilogue up to the closing JSON quote.
			stream := &bodyReader{prefix: buf[1:], in: r.in}
			data, err := splitMultipartWithBoundary(stream, "")
			if _, drainErr := io.Copy(io.Discard, stream); drainErr != nil {
				return nil, drainErr
			}
			if err != nil {
				data = parts{Malformed: true}
			}
			data.Auth = r.auth
			r.scratch = buf
			return json.Marshal(data)
		}
	}
}

// bodyReader reads a JSON string without its surrounding quotes. Yakit
// uses \u00xx to carry individual octets, including those above 0x7f.
type bodyReader struct {
	prefix []byte
	in     *bufio.Reader
	rest   []byte
	done   bool
}

func (r *bodyReader) next() (byte, error) {
	if len(r.prefix) > 0 {
		b := r.prefix[0]
		r.prefix = r.prefix[1:]
		return b, nil
	}
	if r.in == nil {
		return 0, io.ErrUnexpectedEOF
	}
	c, err := r.in.ReadByte()
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return c, err
}
func (r *bodyReader) Read(p []byte) (int, error) {
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	if r.done {
		return n, io.EOF
	}
	for n < len(p) {
		c, err := r.next()
		if err != nil {
			return n, err
		}
		if c == '"' {
			r.done = true
			return n, io.EOF
		}
		if c == '\\' {
			c, err = r.next()
			if err != nil {
				return n, err
			}
			switch c {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case 't':
				c = '\t'
			case '\\', '/', '"':
			case 'u':
				var v rune
				for range 4 {
					d, e := r.next()
					if e != nil {
						return n, e
					}
					v *= 16
					switch {
					case '0' <= d && d <= '9':
						v += rune(d - '0')
					case 'a' <= d && d <= 'f':
						v += rune(d - 'a' + 10)
					case 'A' <= d && d <= 'F':
						v += rune(d - 'A' + 10)
					default:
						return n, errors.New("invalid multipart escape")
					}
				}
				// Some exporters have already replaced invalid bytes with U+FFFD.
				if v <= 255 || v == utf8.RuneError {
					c = byte(v)
				} else {
					var tmp [utf8.UTFMax]byte
					k := utf8.EncodeRune(tmp[:], v)
					m := copy(p[n:], tmp[:k])
					n += m
					if m < k {
						r.rest = append(r.rest[:0], tmp[m:k]...)
					}
					continue
				}
			default:
				return n, errors.New("invalid multipart escape")
			}
		}
		p[n] = c
		n++
	}
	return n, nil
}

type parts struct {
	Files            []Upload
	Fields           map[string]string
	RawFields        map[string][]string
	Boundary         string
	Auth             string `json:"Auth,omitempty"`
	Oversized        bool
	Malformed        bool
	TextPrefix       bool
	Base64TextPrefix bool
}

var errIncompleteMultipart = errors.New("incomplete HAR multipart data")

// closingBoundaryReader verifies that the RFC 2046 closing delimiter line
// ("--<boundary>--") was actually observed before mime/multipart returns
// io.EOF (NextRawPart also returns io.EOF when input terminates immediately
// after an opening "--<boundary>\r\n" line with zero part headers).
type closingBoundaryReader struct {
	r          io.Reader
	target     []byte
	pos        int
	trailOK    bool
	sawCR      bool
	sawClosing bool
}

func newClosingBoundaryReader(r io.Reader, boundary string) *closingBoundaryReader {
	return &closingBoundaryReader{
		r:       r,
		target:  []byte("--" + boundary + "--"),
		trailOK: true,
	}
}

func (c *closingBoundaryReader) feed(b []byte) {
	if c.sawClosing {
		return
	}
	tLen := len(c.target)
	for _, ch := range b {
		if ch == '\n' {
			if c.pos == tLen && c.trailOK {
				c.sawClosing = true
				return
			}
			c.pos = 0
			c.trailOK = true
			c.sawCR = false
			continue
		}
		if c.pos < 0 {
			continue
		}
		if c.pos < tLen {
			if ch == c.target[c.pos] {
				c.pos++
			} else {
				c.pos = -1
			}
		} else if ch == '\r' && !c.sawCR {
			c.sawCR = true
		} else if (ch == ' ' || ch == '\t') && !c.sawCR {
		} else {
			c.trailOK = false
		}
	}
}

func (c *closingBoundaryReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.feed(p[:n])
	}
	if err == io.EOF && !c.sawClosing && c.pos == len(c.target) && c.trailOK && !c.sawCR {
		c.sawClosing = true
	}
	return n, err
}

// Discard the preamble before handing the stream to mime/multipart: the
// standard reader cannot skip a single preamble line larger than its buffer.
func splitMultipartWithBoundary(src io.Reader, explicitBoundary string) (parts, error) {
	in := bufio.NewReader(src)
	var out parts
	var stream io.Reader
	continuation := false
	for scanned := 0; scanned < maxString; {
		chunk, err := in.ReadSlice('\n')
		scanned += len(chunk)
		if err == bufio.ErrBufferFull {
			continuation = true
			continue
		}
		if err != nil || scanned > maxString {
			return parts{}, errIncompleteMultipart
		}
		if continuation {
			continuation = false
			continue
		}
		line := bytes.TrimRight(chunk, "\r\n \t")
		if len(line) <= 2 || len(line) > 258 || !bytes.HasPrefix(line, []byte("--")) {
			continue
		}
		if explicitBoundary != "" && string(line[2:]) != explicitBoundary {
			continue
		}
		out.Boundary = string(line[2:])
		stream = io.MultiReader(bytes.NewReader(chunk), in)
		break
	}
	if stream == nil {
		return parts{}, errIncompleteMultipart
	}
	tracker := newClosingBoundaryReader(stream, out.Boundary)
	reader := multipart.NewReader(tracker, out.Boundary)
	const maxParts = 1024
	const maxTextBytes = 8 << 20
	textBytes := 0
	for count := 0; ; count++ {
		part, err := reader.NextRawPart()
		if err == io.EOF && count > 0 && tracker.sawClosing {
			return out, nil
		}
		if err != nil || count >= maxParts || part.FormName() == "" {
			return parts{}, errIncompleteMultipart
		}
		field, name := part.FormName(), part.FileName()
		if name != "" {
			size, err := io.Copy(io.Discard, part)
			if err != nil {
				return parts{}, errIncompleteMultipart
			}
			out.Files = append(out.Files, Upload{field, name, part.Header.Get("Content-Type"), size})
			continue
		}
		// A partial text field must never be classified as a file: the
		// discarded suffix can contain credentials echoed by later entries.
		head, err := io.ReadAll(io.LimitReader(part, maxString+1))
		textBytes += len(head)
		if err != nil || len(head) > maxString || textBytes > maxTextBytes || !utf8.Valid(head) {
			return parts{}, errIncompleteMultipart
		}
		if out.Fields == nil {
			out.Fields = make(map[string]string)
			out.RawFields = make(map[string][]string)
		}
		val := string(head)
		out.Fields[field] = val
		out.RawFields[field] = append(out.RawFields[field], val)
	}
}

type harText struct {
	raw        string
	fromObject bool
	parts
}

func (t *harText) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '{' {
		t.fromObject = true
		return json.Unmarshal(b, &t.parts)
	}
	// Apply the same octet semantics to small, complete MIME strings.
	if len(b) > 4 && b[0] == '"' && b[1] == '-' && b[2] == '-' && hasLeadingMultipartHeader(peekDecodedJSONPrefix(b[1:], 4096)) {
		var err error
		t.parts, err = splitMultipartWithBoundary(&bodyReader{prefix: b[1:]}, "")
		if err != nil {
			t.parts = parts{Malformed: true}
		}
		return nil
	}
	return json.Unmarshal(b, &t.raw)
}

func (t *harText) verifyOrigin(expectedAuth string) bool {
	if !t.fromObject {
		return true
	}
	if expectedAuth == "" || t.Auth != expectedAuth {
		return false
	}
	t.Auth = ""
	return true
}

type pair struct{ Name, Value, FileName, ContentType string }
type body struct {
	MimeType, Encoding string
	Text               harText
	Params             []pair
}
type entry struct {
	StartedDateTime string
	Time            *float64
	MetaData        struct {
		ID       int64
		Duration int64
		Updated  string `json:"updated_at"`
	}
	Request struct {
		Method, URL                   string
		Headers, QueryString, Cookies []pair
		PostData                      body
		BodySize                      int64
	}
	Response struct {
		Status           int
		RedirectURL      string
		Headers, Cookies []pair
		Content          body
	}
}

func readEntries(in io.Reader, accept func(*entry) error) error {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	cr := &compactReader{
		in:   bufio.NewReaderSize(in, 64<<10),
		auth: hex.EncodeToString(nonce[:]),
	}
	d := json.NewDecoder(cr)
	bad := errors.New("invalid HAR structure")
	found := false
	var object func(bool) error
	object = func(root bool) error {
		if t, e := d.Token(); e != nil || t != json.Delim('{') {
			return bad
		}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return bad
			}
			switch {
			case root && k == "log":
				if err := object(false); err != nil {
					return err
				}
			case !root && k == "entries":
				if t, e := d.Token(); e != nil || t != json.Delim('[') || found {
					return bad
				}
				found = true
				for d.More() {
					var item entry
					if d.Decode(&item) != nil {
						return bad
					}
					if !item.Request.PostData.Text.verifyOrigin(cr.auth) || !item.Response.Content.Text.verifyOrigin(cr.auth) {
						return bad
					}
					if err := accept(&item); err != nil {
						return err
					}
				}
				if t, e := d.Token(); e != nil || t != json.Delim(']') {
					return bad
				}
			default:
				if d.Decode(new(json.RawMessage)) != nil {
					return bad
				}
			}
		}
		if t, e := d.Token(); e != nil || t != json.Delim('}') {
			return bad
		}
		return nil
	}
	if err := object(true); err != nil {
		return err
	}
	if !found {
		return bad
	}
	if _, e := d.Token(); e != io.EOF {
		return bad
	}
	return nil
}
