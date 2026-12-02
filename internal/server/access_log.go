package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync/atomic"
)

// statusWriter records the final HTTP status while preserving the interfaces
// used by the reverse proxy for streaming and WebSocket upgrades.
type statusWriter struct {
	http.ResponseWriter
	status atomic.Int32
}

func (writer *statusWriter) Status() int {
	if status := writer.status.Load(); status != 0 {
		return int(status)
	}
	return http.StatusOK
}

func (writer *statusWriter) WriteHeader(code int) {
	// Informational 1xx responses (except 101 WebSocket upgrades) are
	// provisional; record only the final status in access logs.
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		if writer.status.Load() == 0 {
			writer.ResponseWriter.WriteHeader(code)
		}
		return
	}
	if writer.status.CompareAndSwap(0, int32(code)) {
		writer.ResponseWriter.WriteHeader(code)
	}
}

func (writer *statusWriter) Write(data []byte) (int, error) {
	if writer.status.Load() == 0 {
		writer.WriteHeader(http.StatusOK)
	}
	return writer.ResponseWriter.Write(data)
}

func (writer *statusWriter) ReadFrom(reader io.Reader) (int64, error) {
	if writer.status.Load() == 0 {
		writer.WriteHeader(http.StatusOK)
	}
	return io.Copy(writer.ResponseWriter, reader)
}

func (writer *statusWriter) Flush() {
	_ = writer.FlushError()
}

func (writer *statusWriter) FlushError() error {
	if writer.status.Load() == 0 {
		writer.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(writer.ResponseWriter).Flush()
}

func (writer *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	connection, buffered, err := http.NewResponseController(writer.ResponseWriter).Hijack()
	if err == nil {
		writer.status.CompareAndSwap(0, http.StatusSwitchingProtocols)
	}
	return connection, buffered, err
}

func (writer *statusWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}
