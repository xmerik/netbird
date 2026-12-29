package messages

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMarshalTransportMsgToStampsInPlace(t *testing.T) {
	peerID := HashID("abdFAaBcawquEiCMzAabYosuUaGLtSNhKxz+")
	body := []byte("ciphertext-bytes")

	for _, version := range []ProtocolVersion{ProtocolV1, ProtocolV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			frame := make([]byte, TransportHeaderLen+len(body))
			copy(frame[TransportHeaderLen:], body)
			payload := frame[TransportHeaderLen:]

			out, err := MarshalTransportMsgTo(frame[:0], version, peerID, payload)
			require.NoError(t, err)
			require.Equal(t, byte(version), out[0])
			require.Equal(t, byte(MsgTypeTransport), out[1])
			require.Same(t, &payload[0], &out[TransportHeaderLen])
			require.Equal(t, body, out[TransportHeaderLen:])

			id, got, err := UnmarshalTransportMsg(out)
			require.NoError(t, err)
			require.Equal(t, peerID, *id)
			require.Equal(t, body, got)

			allocs := testing.AllocsPerRun(100, func() {
				out, err = MarshalTransportMsgTo(frame[:0], version, peerID, payload)
				if err != nil {
					panic(err)
				}
			})
			require.Zero(t, allocs)
		})
	}
}
