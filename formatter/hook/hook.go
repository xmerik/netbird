package hook

import (
	"fmt"
	"path"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/context"
)

type ExecutionContext string

const (
	ExecutionContextKey = "executionContext"

	HTTPSource   ExecutionContext = "HTTP"
	GRPCSource   ExecutionContext = "GRPC"
	SystemSource ExecutionContext = "SYSTEM"
	MCPSource    ExecutionContext = "MCP"
)

// ContextHook is a custom hook for add the source information for the entry
type ContextHook struct {
	goModuleName string
}

// NewContextHook instantiate a new context hook
func NewContextHook() *ContextHook {
	hook := &ContextHook{}
	hook.goModuleName = hook.moduleName() + "/"
	return hook
}

// Levels set the supported levels for this hook
func (hook ContextHook) Levels() []logrus.Level {
	return logrus.AllLevels
}

// Fire extend with the source information the entry.Data
func (hook ContextHook) Fire(entry *logrus.Entry) error {
	caller := &runtime.Frame{Line: 0, File: "caller_not_available"}
	if entry.Caller != nil {
		caller = entry.Caller
	}
	src := hook.parseSrc(caller.File)
	entry.Data[EntryKeySource] = fmt.Sprintf("%s:%v", src, caller.Line)
	return hook.applyContext(entry)
}

// LogcatHook adds the same context fields as ContextHook, and the caller
// source only at Trace. ReportCaller stays off so other levels do not walk
// the stack.
type LogcatHook struct {
	ContextHook
}

// NewLogcatHook builds the hook SetLogcatFormatter installs.
func NewLogcatHook() *LogcatHook {
	return &LogcatHook{ContextHook: *NewContextHook()}
}

// Fire records context fields on every line and the caller only at Trace.
func (hook LogcatHook) Fire(entry *logrus.Entry) error {
	if entry.Level == logrus.TraceLevel {
		caller := entry.Caller
		if caller == nil {
			caller = traceCaller()
		}
		src := hook.parseSrc(caller.File)
		if entry.Data == nil {
			entry.Data = logrus.Fields{}
		}
		entry.Data[EntryKeySource] = fmt.Sprintf("%s:%v", src, caller.Line)
	}
	return hook.applyContext(entry)
}

func (hook ContextHook) applyContext(entry *logrus.Entry) error {
	additionalEntries(entry)

	if entry.Context == nil {
		return nil
	}

	source, ok := entry.Context.Value(ExecutionContextKey).(ExecutionContext)
	if !ok {
		return nil
	}

	entry.Data["context"] = source

	addFields(entry)

	return nil
}

// traceCaller finds the first frame outside logrus and this hook. It runs
// only for Trace lines.
func traceCaller() *runtime.Frame {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		file := frame.File
		if file != "" && !skipCallerFrame(file) {
			return &frame
		}
		if !more {
			break
		}
	}
	return &runtime.Frame{File: "caller_not_available"}
}

func skipCallerFrame(file string) bool {
	return strings.Contains(file, "sirupsen/logrus") ||
		strings.Contains(file, "/formatter/hook/") ||
		strings.Contains(file, "/runtime/")
}

func (hook ContextHook) moduleName() string {
	info, ok := debug.ReadBuildInfo()
	if ok && info.Main.Path != "" {
		return info.Main.Path
	}

	return "netbird"
}

func (hook ContextHook) parseSrc(filePath string) string {
	netbirdPath := strings.SplitAfter(filePath, hook.goModuleName)
	if len(netbirdPath) > 1 {
		return netbirdPath[len(netbirdPath)-1]
	}

	// in case of forked repo
	netbirdPath = strings.SplitAfter(filePath, "netbird/")
	if len(netbirdPath) > 1 {
		return netbirdPath[len(netbirdPath)-1]
	}

	// in case if log entry is come from external pkg
	_, pkg := path.Split(path.Dir(filePath))
	file := path.Base(filePath)
	return fmt.Sprintf("%s/%s", pkg, file)
}

func addFields(entry *logrus.Entry) {
	if ctxReqID, ok := entry.Context.Value(context.RequestIDKey).(string); ok {
		entry.Data[context.RequestIDKey] = ctxReqID
	}
	if ctxAccountID, ok := entry.Context.Value(context.AccountIDKey).(string); ok {
		entry.Data[context.AccountIDKey] = ctxAccountID
	}
	if ctxUserAgent, ok := entry.Context.Value(context.UserAgentKey).(string); ok {
		entry.Data[context.UserAgentKey] = ctxUserAgent
	}
	if ctxInitiatorID, ok := entry.Context.Value(context.UserIDKey).(string); ok {
		entry.Data[context.UserIDKey] = ctxInitiatorID
	}
	if ctxDeviceID, ok := entry.Context.Value(context.PeerIDKey).(string); ok {
		entry.Data[context.PeerIDKey] = ctxDeviceID
	}
}
