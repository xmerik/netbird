package formatter

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestLogcatCallerOnlyAtTrace(t *testing.T) {
	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetLevel(logrus.TraceLevel)
	SetLogcatFormatter(logger)
	if logger.ReportCaller {
		t.Fatal("logcat must not report the caller on every line")
	}

	logger.Info("hello")
	info := buf.String()
	if strings.Contains(info, "caller_not_available") || strings.Contains(info, "_test.go") {
		t.Fatalf("info line carried a caller: %s", info)
	}

	buf.Reset()
	logger.Trace("trace-hello")
	trace := buf.String()
	if !strings.Contains(trace, "logcat_caller_test.go") {
		t.Fatalf("trace line should carry the caller, got: %s", trace)
	}
}
