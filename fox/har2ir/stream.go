// Package har2ir converts offline HAR captures to a sanitized, deterministic
// description of HTTP flows. It never replays traffic or executes case code.
package har2ir

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"strings"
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
				return []byte(`""`), nil
			}
			return append(buf, '"'), nil
		}
		if len(buf) < maxString {
			buf = append(buf, c)
		} else {
			tooLarge = true
		}
		escaped = !escaped && c == '\\'
		if len(buf) == 512 && bytes.HasPrefix(buf, []byte(`"--`)) && bytes.Contains(bytes.ToLower(buf), []byte("content-disposition:")) {
			// Replay only the lookahead, then unescape the remaining bytes directly
			// into the MIME parser. Drain the epilogue up to the closing JSON quote.
			stream := &bodyReader{prefix: buf[1:], in: r.in}
			data := splitMultipart(stream)
			if _, err := io.Copy(io.Discard, stream); err != nil {
				return nil, err
			}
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
	Files  []Upload
	Fields map[string]string
}

func splitMultipart(src io.Reader) parts {
	in := bufio.NewReader(src)
	line, err := in.ReadSlice('\n')
	if err != nil || !bytes.HasPrefix(line, []byte("--")) {
		return parts{}
	}
	boundary := strings.TrimSpace(string(line[2:]))
	reader := multipart.NewReader(io.MultiReader(strings.NewReader(string(line)), in), boundary)
	var out parts
	for {
		part, err := reader.NextRawPart()
		if err != nil {
			break
		}
		field, name := part.FormName(), part.FileName()
		var head []byte
		if name == "" {
			head, _ = io.ReadAll(io.LimitReader(part, 4096))
		}
		size, err := io.Copy(io.Discard, part)
		if err != nil {
			break
		}
		if name == "" && size == 0 && utf8.Valid(head) {
			if out.Fields == nil {
				out.Fields = make(map[string]string)
			}
			out.Fields[field] = string(head)
		} else {
			out.Files = append(out.Files, Upload{field, name, part.Header.Get("Content-Type"), size + int64(len(head))})
		}
	}
	return out
}

type harText struct {
	raw string
	parts
}

func (t *harText) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '{' {
		return json.Unmarshal(b, &t.parts)
	}
	// Apply the same octet semantics to small, complete MIME strings.
	if bytes.HasPrefix(b, []byte{'"', '-', '-'}) && bytes.Contains(bytes.ToLower(b), []byte("content-disposition:")) {
		t.parts = splitMultipart(&bodyReader{prefix: b[1:]})
		return nil
	}
	return json.Unmarshal(b, &t.raw)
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
		Headers, Cookies []pair
		Content          body
	}
}

func readEntries(in io.Reader, accept func(*entry)) error {
	d := json.NewDecoder(&compactReader{in: bufio.NewReaderSize(in, 64<<10)})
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
					accept(&item)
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
	if object(true) != nil || !found {
		return bad
	}
	if _, e := d.Token(); e != io.EOF {
		return bad
	}
	return nil
}
