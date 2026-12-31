package api

import (
	"io"
	"log"
	"net/http"
)

// snapshot streams a backup of the encrypted store. The snapshot contains only
// ciphertext, but it is the entire dataset, so this is a privileged operation.
func (h *Handler) snapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="ubixvault.snapshot"`)
	cw := &countingWriter{w: w}
	err := h.core.Snapshot(r.Context(), cw)
	if err == nil {
		return
	}
	if cw.n == 0 {
		w.Header().Del("Content-Disposition")
		writeInternal(w, err)
		return
	}
	// The 200 is already sent. Ending the response normally would make a partial
	// backup look complete, so break the connection: the client gets an error.
	log.Printf("api: snapshot failed after %d bytes, connection aborted: %v", cw.n, err)
	panic(http.ErrAbortHandler)
}

// countingWriter counts the bytes passed on to w.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
