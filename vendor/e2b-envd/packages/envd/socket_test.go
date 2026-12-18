package main

import (
	"context"
	"flag"
	"net"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSocketFlagIsRegistered(t *testing.T) {
	parseFlags()

	f := flag.Lookup("socket")
	require.NotNil(t, f)
	assert.Empty(t, f.DefValue)
}

func TestListenOnSocketLeavesTCPUnbound(t *testing.T) {
	// A free TCP port, released so that only envd could bind it again.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := probe.Addr().String()
	require.NoError(t, probe.Close())

	socket := filepath.Join(t.TempDir(), "envd.sock")
	listener, err := listen(addr, socket)
	require.NoError(t, err)
	assert.Equal(t, "unix", listener.Addr().Network())
	assert.Equal(t, socket, listener.Addr().String())

	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	go s.Serve(listener)
	t.Cleanup(func() { s.Close() })

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	response, err := client.Get("http://envd/health")
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	assert.Equal(t, http.StatusNoContent, response.StatusCode)

	_, err = net.Dial("tcp", addr)
	assert.Error(t, err, "envd must not listen on TCP when -socket is set")
}

func TestListenWithoutSocketUsesTCP(t *testing.T) {
	listener, err := listen("127.0.0.1:0", "")
	require.NoError(t, err)
	defer listener.Close()
	assert.Equal(t, "tcp", listener.Addr().Network())
}
