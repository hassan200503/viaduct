package integration

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHTTPProxyPlainAndStreaming(t *testing.T) {
	env := Start(t, "", "")
	st := env.GetStatus(t)
	if st.HTTPProxyListen != env.HTTPProxyAddr() {
		t.Fatalf("http_proxy_listen = %q, want %q", st.HTTPProxyListen, env.HTTPProxyAddr())
	}
	if st.SystemProxy || st.SystemProxyActive {
		t.Fatalf("test client unexpectedly enabled system proxy: %+v", st)
	}

	c := env.HTTPProxyClient(60 * time.Second)
	defer c.CloseIdleConnections()

	resp, err := c.Get(env.OriginURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz through HTTP proxy: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /healthz: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "origin ok\n" {
		t.Fatalf("GET /healthz = %d %q", resp.StatusCode, body)
	}

	up := mustRand(t, 512<<10)
	resp, err = c.Post(env.OriginURL+"/echo", "application/octet-stream", bytes.NewReader(up))
	if err != nil {
		t.Fatalf("POST /echo through HTTP proxy: %v", err)
	}
	echo, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /echo: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(echo, up) {
		t.Fatalf("POST /echo status=%d sent=%d got=%d", resp.StatusCode, len(up), len(echo))
	}

	const size = 1 << 20
	resp, err = c.Get(fmt.Sprintf("%s/bytes?n=%d", env.OriginURL, size))
	if err != nil {
		t.Fatalf("GET /bytes through HTTP proxy: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /bytes: %v", err)
	}
	want := bytes.Repeat([]byte("0123456789abcdef"), (size+15)/16)[:size]
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
		t.Fatalf("GET /bytes status=%d len=%d", resp.StatusCode, len(got))
	}

	second := startOrigin(t)
	resp, err = c.Get(second.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET second origin through HTTP proxy: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "origin ok\n" {
		t.Fatalf("second origin = %d %q err=%v", resp.StatusCode, body, err)
	}

	st = env.GetStatus(t)
	if st.BytesDown == 0 || st.BytesUp == 0 {
		t.Fatalf("byte counters not moving: %+v", st)
	}
}

func TestHTTPProxyCONNECTAndRawHTTP(t *testing.T) {
	env := Start(t, "", "")
	target := fmt.Sprintf("%s:%d", env.OriginHost, env.OriginPort)

	t.Run("pipelined CONNECT payload", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", env.HTTPProxyAddr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		inner := fmt.Sprintf("GET /healthz HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
		head := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n", target, target)
		if _, err := conn.Write([]byte(head + inner)); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT status: %v", err)
		}
		if !strings.HasPrefix(statusLine, "HTTP/1.1 200 ") {
			t.Fatalf("CONNECT status = %q", statusLine)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read CONNECT header: %v", err)
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read inner response: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read inner body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "origin ok\n" {
			t.Fatalf("inner response = %d %q", resp.StatusCode, body)
		}
	})

	t.Run("plain request without Host", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", env.HTTPProxyAddr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		req := fmt.Sprintf("GET http://%s/healthz HTTP/1.1\r\n\r\n", target)
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "origin ok\n" {
			t.Fatalf("response = %d %q", resp.StatusCode, body)
		}
	})

	t.Run("malformed request", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", env.HTTPProxyAddr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("NOT-HTTP\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if !strings.HasPrefix(line, "HTTP/1.1 400 ") {
			t.Fatalf("malformed request response = %q", line)
		}
	})
}
