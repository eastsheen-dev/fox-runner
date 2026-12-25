package fox_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
)

func TestDateOffsetDayBoundsAndRandChoice(t *testing.T) {
	var (
		gotAnalysisBody map[string]any
		gotGraphBody    map[string]any
		gotDailyBody    map[string]any
	)

	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode %s body: %v", r.URL.Path, err)
		}
		switch r.URL.Path {
		case "/shop/app/get_metrics_analysis_result":
			gotAnalysisBody = body
			return jsonHTTPResponse(200, `{"code":0,"data":{"ok":true}}`), nil
		case "/shop/app/get_metrics_graph_data":
			gotGraphBody = body
			return jsonHTTPResponse(200, `{"code":0,"data":{"ok":true}}`), nil
		case "/shop/app/get_daily_metrics_analysis_result":
			gotDailyBody = body
			return jsonHTTPResponse(200, `{"code":0,"data":{"ok":true}}`), nil
		default:
			return jsonHTTPResponse(404, `{"code":404}`), nil
		}
	})}

	yamlSpec := `
config:
  id: test_date_offset_and_bounds
  name: date offset and day bounds
  base_url: "https://mock-metrics.example.invalid"
teststeps:
  - name: multi-day-analysis
    variables:
      dayValue: "${rand_choice(7, 15, 30, 89)}"
      startYearMonthDay: "${date_offset(-$dayValue, '2006/01/02')}"
      endYearMonthDay: "${date_offset(0, '2006/01/02')}"
    request:
      method: POST
      url: /shop/app/get_metrics_analysis_result
      json:
        data:
          start_date: "$startYearMonthDay"
          end_date: "$endYearMonthDay"
        echo: "api-test-/shop/app/get_metrics_analysis_result"
    validate:
      - eq: [status_code, 200]
      - eq: [$.code, 0]
  - name: metrics-graph-data
    variables:
      dayValue: "${rand_int(1, 30)}"
      startTimestamp: "${day_start_ms_str(-$dayValue)}"
      endTimestamp: "${day_end_ms_str(-$dayValue)}"
    request:
      method: POST
      url: /shop/app/get_metrics_graph_data
      json:
        data:
          start_time: "$startTimestamp"
          end_time: "$endTimestamp"
        echo: "pt-test-/shop/app/get_metrics_graph_data"
    validate:
      - eq: [status_code, 200]
      - eq: [$.code, 0]
  - name: daily-metrics-analysis
    variables:
      startTimestamp: "${day_start_ms_str(0)}"
      endTimestamp: "${day_end_ms_str(0)}"
    request:
      method: POST
      url: /shop/app/get_daily_metrics_analysis_result
      json:
        data:
          start_time: "$startTimestamp"
          end_time: "$endTimestamp"
        echo: "pt-test-/shop/app/get_daily_metrics_analysis_result"
    validate:
      - eq: [status_code, 200]
      - eq: [$.code, 0]
`

	tc, err := fox.LoadTestCaseBytes([]byte(yamlSpec), "yaml", "inline.yaml")
	if err != nil {
		t.Fatalf("LoadTestCaseBytes failed: %v", err)
	}
	if err := fox.NewRunner(t).AllowWithoutEnv().WithHTTPClient(client).Run(tc); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	// Verify multi-day analysis date range
	analysisData := gotAnalysisBody["data"].(map[string]any)
	startDateStr := analysisData["start_date"].(string)
	endDateStr := analysisData["end_date"].(string)
	startDate, err := time.Parse("2006/01/02", startDateStr)
	if err != nil {
		t.Fatalf("invalid start_date %q: %v", startDateStr, err)
	}
	endDate, err := time.Parse("2006/01/02", endDateStr)
	if err != nil {
		t.Fatalf("invalid end_date %q: %v", endDateStr, err)
	}
	diffDays := int(endDate.Sub(startDate) / (24 * time.Hour))
	switch diffDays {
	case 7, 15, 30, 89:
	default:
		t.Fatalf("unexpected diffDays=%d (start=%s, end=%s)", diffDays, startDateStr, endDateStr)
	}

	// Verify graph data start_time / end_time are strings for the same day (00:00:00 -> 23:59:59)
	const expectedDaySpanMs = int64(86399 * 1000)
	graphData := gotGraphBody["data"].(map[string]any)
	graphStartMs, err := strconv.ParseInt(graphData["start_time"].(string), 10, 64)
	if err != nil {
		t.Fatalf("parse graph start_time: %v", err)
	}
	graphEndMs, err := strconv.ParseInt(graphData["end_time"].(string), 10, 64)
	if err != nil {
		t.Fatalf("parse graph end_time: %v", err)
	}
	if graphEndMs-graphStartMs != expectedDaySpanMs {
		t.Fatalf("graph day span mismatch: start=%d end=%d diff=%d", graphStartMs, graphEndMs, graphEndMs-graphStartMs)
	}

	// Verify daily analysis start_time / end_time are strings for today (00:00:00 -> 23:59:59)
	dailyData := gotDailyBody["data"].(map[string]any)
	dailyStartMs, err := strconv.ParseInt(dailyData["start_time"].(string), 10, 64)
	if err != nil {
		t.Fatalf("parse daily start_time: %v", err)
	}
	dailyEndMs, err := strconv.ParseInt(dailyData["end_time"].(string), 10, 64)
	if err != nil {
		t.Fatalf("parse daily end_time: %v", err)
	}
	if dailyEndMs-dailyStartMs != expectedDaySpanMs {
		t.Fatalf("daily day span mismatch: start=%d end=%d diff=%d", dailyStartMs, dailyEndMs, dailyEndMs-dailyStartMs)
	}
	if dailyStartMs <= graphStartMs {
		t.Fatalf("expected dailyStartMs (%d) > graphStartMs (%d)", dailyStartMs, graphStartMs)
	}
}
