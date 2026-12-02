package main

import (
	"bytes"
	"io"
	"log"
	"net"
	"os"
	"strconv"
)

func socksDial(up string, host string, port int) (net.Conn, error) {
	c, err := net.Dial("tcp", up)
	if err != nil {
		return nil, err
	}
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	b := make([]byte, 2)
	if _, err = io.ReadFull(c, b); err != nil {
		return nil, err
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port))
	if _, err = c.Write(req); err != nil {
		return nil, err
	}
	rep := make([]byte, 4)
	if _, err = io.ReadFull(c, rep); err != nil {
		return nil, err
	}
	if rep[1] != 0 {
		return nil, io.EOF
	}
	switch rep[3] {
	case 1:
		io.ReadFull(c, make([]byte, 6))
	case 3:
		n := make([]byte, 1)
		io.ReadFull(c, n)
		io.ReadFull(c, make([]byte, int(n[0])+2))
	case 4:
		io.ReadFull(c, make([]byte, 18))
	}
	return c, nil
}

func pump(a, b net.Conn) {
	io.Copy(a, b)
	if ta, ok := a.(*net.TCPConn); ok {
		ta.CloseWrite()
	}
	if tb, ok := b.(*net.TCPConn); ok {
		tb.CloseWrite()
	}
}

func main() {
	listen := os.Args[1]
	up := os.Args[2]
	l, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			var buf bytes.Buffer
			tmp := make([]byte, 8192)
			end := -1
			for end < 0 {
				n, err := c.Read(tmp)
				if err != nil {
					return
				}
				buf.Write(tmp[:n])
				end = bytes.Index(buf.Bytes(), []byte("\r\n\r\n"))
			}
			head := buf.Bytes()[:end]
			line := string(bytes.SplitN(head, []byte("\r\n"), 2)[0])
			if !bytes.HasPrefix([]byte(line), []byte("CONNECT ")) {
				return
			}
			hp := line[8:]
			if i := bytes.IndexByte([]byte(hp), ' '); i >= 0 {
				hp = hp[:i]
			}
			host, portS, err := net.SplitHostPort(hp)
			if err != nil {
				return
			}
			port, _ := strconv.Atoi(portS)
			uc, err := socksDial(up, host, port)
			if err != nil {
				c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
				return
			}
			defer uc.Close()
			c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			residual := buf.Bytes()[end+4:]
			if len(residual) > 0 {
				uc.Write(residual)
			}
			go pump(c, uc)
			pump(uc, c)
		}(c)
	}
}
