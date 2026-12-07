package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/midnight-wonderer/bastiodon-gate/core"
)

const maxHeaderLineBytes = 16 * 1024

// Wire operations exchanged over local IPC before raw stream takeover.
const (
	OpConnect = "connect"
	OpStatus  = "status"
	OpStop    = "stop"
)

// Request is the single-line JSON command sent to the daemon.
type Request struct {
	Op   string `json:"op"`
	Host string `json:"host,omitempty"`
	Port uint16 `json:"port,omitempty"`
}

// Response is the single-line JSON reply sent by the daemon before stream takeover.
type Response struct {
	OK     bool               `json:"ok"`
	Error  string             `json:"error,omitempty"`
	Status *core.TunnelStatus `json:"status,omitempty"`
}

func writeMessage(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal ipc message: %w", err)
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

// readMessage reads a single '\n'-terminated JSON line without reading ahead into stream data.
func readMessage(r io.Reader, v any) error {
	var buf [1]byte
	line := make([]byte, 0, 128)
	for {
		n, err := r.Read(buf[:])
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			if len(line) >= maxHeaderLineBytes {
				return errors.New("ipc header exceeds maximum line size")
			}
			line = append(line, buf[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				break
			}
			return err
		}
	}
	if len(line) == 0 {
		return io.EOF
	}
	return json.Unmarshal(line, v)
}
