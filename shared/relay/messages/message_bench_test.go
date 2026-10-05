package messages

import (
	"testing"
)

func BenchmarkMarshalTransportMsg(b *testing.B) {
	peerID := HashID("abdFAaBcawquEiCMzAabYosuUaGLtSNhKxz+")
	payload := make([]byte, 1280)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := MarshalTransportMsg(CurrentProtocolVersion, peerID, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMarshalTransportMsgTo_Pooled(b *testing.B) {
	peerID := HashID("abdFAaBcawquEiCMzAabYosuUaGLtSNhKxz+")
	payload := make([]byte, 1280)
	dst := make([]byte, 0, 2048)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msg, err := MarshalTransportMsgTo(dst, CurrentProtocolVersion, peerID, payload)
		if err != nil {
			b.Fatal(err)
		}
		dst = msg[:0]
	}
}
