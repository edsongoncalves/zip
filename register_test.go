package zip

import (
	"bytes"
	"compress/flate"
	"io"
	"testing"
)

func TestSetDeflateLevel(t *testing.T) {
	defer SetDeflateLevel(flate.BestSpeed)

	SetDeflateLevel(flate.HuffmanOnly)

	flateMu.Lock()
	got := deflateLevel
	flateMu.Unlock()
	if got != flate.HuffmanOnly {
		t.Fatalf("deflateLevel = %d, want %d", got, flate.HuffmanOnly)
	}
}

func TestSetCompressorAllowsReplacingDeflate(t *testing.T) {
	original := compressor(Deflate)
	defer SetCompressor(Deflate, original)

	called := false
	SetCompressor(Deflate, func(w io.Writer) (io.WriteCloser, error) {
		called = true
		return &nopCloser{w}, nil
	})

	comp := compressor(Deflate)
	wc, err := comp(new(bytes.Buffer))
	if err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("custom Deflate compressor was not called")
	}
}
