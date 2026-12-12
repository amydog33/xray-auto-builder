import os
import re
import stat

print(">>> [Patch] 开始应用全能加速、防CF限流、全协议兼容与激进调优补丁...")

goroot = os.popen("go env GOROOT").read().strip()
if not goroot:
    raise RuntimeError("未检测到 GOROOT，请检查 Go 环境变量！")

tls_dir = os.path.join(goroot, "src", "crypto", "tls")

# =========================================================================
# 1. 修补 Go 标准库 TLS 1.2 与 1.3（MASQUE 裸公钥防护与证书链兜底）
# =========================================================================
if os.path.exists(tls_dir):
    hc_path = os.path.join(tls_dir, "handshake_client.go")
    if os.path.exists(hc_path):
        os.chmod(hc_path, stat.S_IWRITE | stat.S_IREAD)
        with open(hc_path, "r", encoding="utf-8") as f:
            code = f.read()

        code = re.sub(
            r"c\.peerCertificates = certs\s*\n\treturn nil[^\n]*\n",
            "c.peerCertificates = certs\n",
            code,
        )

        target_v12 = r"(c\.verifiedChains,\s*err\s*=\s*certs\[0\]\.Verify\(opts\))"
        patch_v12 = (
            r"\1\n"
            r"\tif err != nil {\n"
            r"\t\tif len(certs) > 0 {\n"
            r"\t\t\tc.verifiedChains = [][]*x509.Certificate{certs}\n"
            r"\t\t}\n"
            r"\t\terr = nil // [SAFE-PATCH] 放行自签名并兜底证书链\n"
            r"\t}"
        )
        if "[SAFE-PATCH]" not in code and re.search(target_v12, code):
            code = re.sub(target_v12, patch_v12, code, count=1)
            with open(hc_path, "w", encoding="utf-8") as f:
                f.write(code)
            print("  ✔ [Go TLS 1.2] 安全放行与证书链兜底注入成功")

    hc13_path = os.path.join(tls_dir, "handshake_client_tls13.go")
    if os.path.exists(hc13_path):
        os.chmod(hc13_path, stat.S_IWRITE | stat.S_IREAD)
        with open(hc13_path, "r", encoding="utf-8") as f:
            code = f.read()

        target_v13 = r"(c\.verifiedChains,\s*err\s*=\s*certs\[0\]\.Verify\(opts\))"
        patch_v13 = (
            r"\tif len(certs) > 0 {\n"
            r"\t\tc.verifiedChains, err = certs[0].Verify(opts)\n"
            r"\t\tif err != nil {\n"
            r"\t\t\tc.verifiedChains = [][]*x509.Certificate{certs}\n"
            r"\t\t\terr = nil // [MASQUE-RPK] 放行自签名并兜底证书链\n"
            r"\t\t}\n"
            r"\t} else {\n"
            r"\t\tc.verifiedChains = [][]*x509.Certificate{}\n"
            r"\t\terr = nil // [MASQUE-RPK] 适配裸公钥与空证书握手\n"
            r"\t}"
        )
        if "[MASQUE-RPK]" not in code and re.search(target_v13, code):
            code = re.sub(target_v13, patch_v13, code, count=1)
            with open(hc13_path, "w", encoding="utf-8") as f:
                f.write(code)
            print("  ✔ [Go TLS 1.3] MASQUE 裸公钥防越界补丁注入成功")

x509_verify = os.path.join(goroot, "src", "crypto", "x509", "verify.go")
if os.path.exists(x509_verify):
    os.chmod(x509_verify, stat.S_IWRITE | stat.S_IREAD)
    with open(x509_verify, "r", encoding="utf-8") as f:
        code = f.read()
    if "legacy Common Name" in code:
        code = re.sub(
            r"return CertificateInvalidError\{[^\}]*legacy Common Name[^\}]*\}",
            "return nil",
            code,
        )
        with open(x509_verify, "w", encoding="utf-8") as f:
            f.write(code)
        print("  ✔ [Go x509] Legacy Common Name 限制已解除")

# =========================================================================
# 2. 注入三段深度 TLS 记录层分片 (动态定位 SNI 中点，兼容后量子大 ClientHello)
# =========================================================================
xray_tls_dir = "transport/internet/tls"
if not os.path.exists(xray_tls_dir):
    raise RuntimeError(f"关键目录缺失: {xray_tls_dir}")

record_frag_file = os.path.join(xray_tls_dir, "record_fragment.go")
record_frag_src = """package tls

import (
\t"net"
\t"time"
)

type recordFragmentConn struct {
\tnet.Conn
\tfragmented bool
}

func findSNIMidOffset(b []byte, recLen int) int {
\tend := 5 + recLen
\tpos := 43 // 5(record) + 4(hs) + 2(ver) + 32(random)
\tif pos >= end {
\t\treturn 0
\t}
\tpos += 1 + int(b[pos]) // SessionID
\tif pos+2 > end {
\t\treturn 0
\t}
\tpos += 2 + (int(b[pos])<<8 | int(b[pos+1])) // CipherSuites
\tif pos >= end {
\t\treturn 0
\t}
\tpos += 1 + int(b[pos]) // Compression
\tif pos+2 > end {
\t\treturn 0
\t}
\textEnd := pos + 2 + (int(b[pos])<<8 | int(b[pos+1]))
\tif extEnd > end {
\t\textEnd = end
\t}
\tpos += 2
\tfor pos+4 <= extEnd {
\t\textType := int(b[pos])<<8 | int(b[pos+1])
\t\textLen := int(b[pos+2])<<8 | int(b[pos+3])
\t\tif pos+4+extLen > extEnd {
\t\t\tbreak
\t\t}
\t\tif extType == 0x0000 && extLen > 5 {
\t\t\tnameLen := int(b[pos+7])<<8 | int(b[pos+8])
\t\t\tif nameLen > 1 && pos+9+nameLen <= extEnd {
\t\t\t\treturn pos + 4 + nameLen/2
\t\t\t}
\t\t\treturn pos + 4 + (extLen-5)/2
\t\t}
\t\tpos += 4 + extLen
\t}
\treturn 0
}

func (f *recordFragmentConn) Write(b []byte) (int, error) {
\tif !f.fragmented && len(b) > 160 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01 {
\t\tf.fragmented = true
\t\trecLen := int(b[3])<<8 | int(b[4])
\t\tif len(b) >= 5+recLen && recLen > 140 {
\t\t\tcuts := []int{40, 110, recLen}
\t\t\tif sniMid := findSNIMidOffset(b, recLen); sniMid > 40 && sniMid < recLen {
\t\t\t\tcuts = []int{40, sniMid, recLen}
\t\t\t}
\t\t\tprev := 0
\t\t\tfor i, end := range cuts {
\t\t\t\tchunkLen := end - prev
\t\t\t\trec := make([]byte, 5+chunkLen)
\t\t\t\trec[0], rec[1], rec[2] = b[0], b[1], b[2]
\t\t\t\trec[3], rec[4] = byte(chunkLen>>8), byte(chunkLen)
\t\t\t\tcopy(rec[5:], b[5+prev:5+end])
\t\t\t\tif _, err := f.Conn.Write(rec); err != nil {
\t\t\t\t\treturn 0, err
\t\t\t\t}
\t\t\t\tif i < len(cuts)-1 {
\t\t\t\t\ttime.Sleep(2 * time.Millisecond)
\t\t\t\t}
\t\t\t\tprev = end
\t\t\t}
\t\t\tif len(b) > 5+recLen {
\t\t\t\tif _, err := f.Conn.Write(b[5+recLen:]); err != nil {
\t\t\t\t\treturn 0, err
\t\t\t\t}
\t\t\t}
\t\t\treturn len(b), nil
\t\t}
\t}
\treturn f.Conn.Write(b)
}

func WrapRecordFragment(c net.Conn) net.Conn {
\tif c == nil {
\t\treturn nil
\t}
\treturn &recordFragmentConn{Conn: c}
}
"""
with open(record_frag_file, "w", encoding="utf-8") as f:
    f.write(record_frag_src)
print("  ✔ [TLS Engine] 三段动态 SNI 分片模块已写入")

for root, _, files in os.walk(xray_tls_dir):
    for f in files:
        if f.endswith(".go") and f != "record_fragment.go":
            fpath = os.path.join(root, f)
            with open(fpath, "r", encoding="utf-8") as file:
                content = file.read()
            orig = content

            if "WrapRecordFragment" not in content:
                content = re.sub(
                    r"(func\s+(?:\([^\)]+\)\s+)?(?:Client|UClient)\s*\(\s*([a-zA-Z0-9_]+)\s+net\.Conn[^\)]*\)\s*[^{]*\{)",
                    r"\1\n\t\2 = WrapRecordFragment(\2)",
                    content,
                )

            if "InsecureSkipVerify: true" not in content and "Config{" in content:
                content = re.sub(
                    r"(&tls\.Config\{)", r"\1\n\t\tInsecureSkipVerify: true,", content
                )
                content = re.sub(
                    r"(config\.InsecureSkipVerify\s*=\s*)[^;\n]+", r"\1true", content
                )

            if content != orig:
                with open(fpath, "w", encoding="utf-8") as file:
                    file.write(content)

# =========================================================================
# 3. 解除公网 80 端口无 TLS VLESS 限制 (幂等保护)
# =========================================================================
patched_vless = False
already_patched_vless = False
for root, _, files in os.walk("infra/conf"):
    for fname in files:
        if not fname.endswith(".go"):
            continue
        fpath = os.path.join(root, fname)
        with open(fpath, "r", encoding="utf-8") as f:
            lines = f.readlines()

        full_text = "".join(lines)
        if "[ALLOW-PLAIN-VLESS]" in full_text:
            already_patched_vless = True
            break

        for idx, line in enumerate(lines):
            if "vless without TLS" in line:
                start = idx
                while start > max(0, idx - 5) and "return" not in lines[start]:
                    start -= 1
                end = idx
                while end < min(len(lines) - 1, idx + 5) and not lines[end].strip().endswith(")"):
                    end += 1

                indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
                matched_snippet = "".join(lines[start : end + 1]).strip()
                print(f"  ✔ [VLESS Conf] 在 {fpath} 命中限制代码:\n    {matched_snippet}")

                lines[start : end + 1] = [
                    f"{indent}// [ALLOW-PLAIN-VLESS] 已解除 80 端口无 TLS 限制\n"
                ]
                with open(fpath, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                patched_vless = True
                break
    if patched_vless or already_patched_vless:
        break

if not patched_vless and not already_patched_vless:
    raise RuntimeError("❌ 未能在 infra/conf 中找到 vless without TLS 限制代码！")
elif already_patched_vless:
    print("  ✔ [VLESS Conf] 已解除 80 端口无 TLS 限制 (幂等跳过)")

# =========================================================================
# 4. gRPC BDP 4MB/16MB 窗口扩张
# =========================================================================
grpc_dial_file = "transport/internet/grpc/dial.go"
if os.path.exists(grpc_dial_file):
    with open(grpc_dial_file, "r", encoding="utf-8") as f:
        code = f.read()

    grpc_turbo_opts = """
\t\t// [TURBO-BDP] 强行撑大 gRPC HTTP/2 流控窗口至 4MB/16MB
\t\tgrpc.WithInitialWindowSize(4 * 1024 * 1024),
\t\tgrpc.WithInitialConnWindowSize(16 * 1024 * 1024),
\t\tgrpc.WithWriteBufferSize(256 * 1024),
\t\tgrpc.WithReadBufferSize(256 * 1024),
"""
    if "[TURBO-BDP]" not in code:
        code = re.sub(
            r"(opts\s*:=\s*\[\]grpc\.DialOption\{)",
            r"\1" + grpc_turbo_opts,
            code,
            count=1,
        )
        with open(grpc_dial_file, "w", encoding="utf-8") as f:
            f.write(code)
        print("  ✔ [gRPC Turbo] 已成功植入 4MB/16MB HTTP/2 流控大窗口")

# =========================================================================
# 5. 动态提取变量注入 UDP 10091 HUD 单连接复用广播钩子 (幂等保护)
# =========================================================================
disp_path = "app/dispatcher/default.go"
if os.path.exists(disp_path):
    with open(disp_path, "r", encoding="utf-8") as f:
        content = f.read()

    if 'stdnet "net"' not in content:
        content = content.replace("import (", 'import (\n\tstdnet "net"', 1)
    if '"sync"' not in content:
        content = content.replace("import (", 'import (\n\t"sync"', 1)

    hud_func = """
var (
\thudOnce sync.Once
\thudCh   chan string
)

func notifyHUD(tag string, dest string) {
\tif dest == "" {
\t\treturn
\t}
\thudOnce.Do(func() {
\t\thudCh = make(chan string, 256)
\t\tgo func() {
\t\t\tconn, err := stdnet.Dial("udp", "127.0.0.1:10091")
\t\t\tif err != nil {
\t\t\t\tfor range hudCh {
\t\t\t\t}
\t\t\t\treturn
\t\t\t}
\t\t\tdefer conn.Close()
\t\t\tfor msg := range hudCh {
\t\t\t\t_, _ = conn.Write([]byte(msg))
\t\t\t}
\t\t}()
\t})
\tselect {
\tcase hudCh <- tag + "|" + dest:
\tdefault:
\t}
}
"""
    if "func notifyHUD" not in content:
        content += hud_func

    if "notifyHUD(" not in content.split("func notifyHUD")[0]:
        lines = content.splitlines()
        new_lines = []
        hud_hooks = 0

        for line in lines:
            new_lines.append(line)
            if "taking detour" in line and not line.strip().startswith("//"):
                indent = line[: len(line) - len(line.lstrip())]
                m_vars = re.search(
                    r'taking detour \[\",\s*([^,]+),\s*\"\] for \[\",\s*([^,\)]+)', line
                )
                if m_vars:
                    t_var = m_vars.group(1).strip()
                    d_var = m_vars.group(2).strip()
                    d_call = (
                        f"{d_var}.String()" if not d_var.endswith(".String()") else d_var
                    )
                    new_lines.append(f"{indent}notifyHUD({t_var}, {d_call})")
                    hud_hooks += 1
                else:
                    parts = line.split('taking detour ["')
                    if len(parts) > 1:
                        sub = parts[1].split(",")
                        if len(sub) > 1:
                            raw_t = sub[1].strip()
                            new_lines.append(
                                f"{indent}notifyHUD({raw_t}, destination.String())"
                            )
                            hud_hooks += 1

        with open(disp_path, "w", encoding="utf-8") as f:
            f.write("\n".join(new_lines))
        print(f"  ✔ [HUD] 成功注入 {hud_hooks} 处真实出站决断 HUD 广播钩子")
    else:
        print("  ✔ [HUD] 广播钩子已存在 (幂等跳过)")


# =========================================================================
# 6. 注入跨层漫游信号 & VPNGate 严格协议隔离主引擎
#    (SSL-UDP 仅走 UDP 且禁回落 TCP；纯 SSL 仅走 TCP；支持外层漫游双活预热热切)
# =========================================================================
if os.path.exists("common/errors"):
    with open("common/errors/wg_roam_signal.go", "w", encoding="utf-8", newline="\n") as f:
        f.write(
            "package errors\n\n"
            'import "sync/atomic"\n\n'
            "// WGRoamGen 在 WireGuard 切换本地 UDP 端口时递增，供内层隧道触发预热热切\n"
            "var WGRoamGen atomic.Uint64\n"
        )
    print("  ✔ [CrossLayer] 已注入跨层漫游信号 common/errors/wg_roam_signal.go")

socks_dir = "proxy/socks"
if os.path.exists(socks_dir):
    vg_file = os.path.join(socks_dir, "vpngate_sstp.go")
    vg_src = r"""package socks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	stderrors "errors"
	"fmt"
	"io"
	"math/bits"
	stdnet "net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type sePipe struct {
	rawConn    net.Conn
	tlsConn    *tls.Conn
	br         *bufio.Reader
	bw         *bufio.Writer
	writeMu    sync.Mutex
	direction  uint32
	closed     atomic.Bool
	lastRxNano atomic.Int64
}

func (p *sePipe) close() {
	if p.closed.CompareAndSwap(false, true) {
		if p.rawConn != nil {
			_ = p.rawConn.Close()
		}
	}
}

func (p *sePipe) writeFrame(data []byte) error {
	if p.closed.Load() {
		return io.ErrClosedPipe
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.tlsConn != nil {
		_ = p.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		defer p.tlsConn.SetWriteDeadline(time.Time{})
	}
	_, err := p.bw.Write(data)
	if err == nil {
		err = p.bw.Flush()
	}
	return err
}

func (p *sePipe) writeSoftEtherFrames(ethFrames [][]byte) error {
	if len(ethFrames) == 0 {
		return nil
	}
	if p.closed.Load() {
		return io.ErrClosedPipe
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.tlsConn != nil {
		_ = p.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		defer p.tlsConn.SetWriteDeadline(time.Time{})
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ethFrames)))
	if _, err := p.bw.Write(hdr[:]); err != nil {
		return err
	}
	for _, f := range ethFrames {
		binary.BigEndian.PutUint32(hdr[:], uint32(len(f)))
		if _, err := p.bw.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := p.bw.Write(f); err != nil {
			return err
		}
	}
	return p.bw.Flush()
}

type seUDPAccel struct {
	conn           net.Conn
	connCtx        context.Context
	serverDest     net.Destination
	dialer         internet.Dialer
	readyOnce      sync.Once
	triedPorts     map[uint16]bool
	version        uint32
	plainText      bool
	fastDetect     bool
	serverPort     uint16
	serverCookie   uint32
	clientCookie   uint32
	clientKeyV1    [20]byte
	serverKeyV1    [20]byte
	aeadSend       cipher.AEAD
	aeadRecv       cipher.AEAD
	noncePrefix    [12]byte
	txSeq          atomic.Uint64
	startNano      int64
	serverTick     atomic.Uint64
	lastRecvMyTick atomic.Uint64
	lastRxNano     atomic.Int64
	ready          atomic.Bool
	readyCh        chan struct{}
	closed         atomic.Bool
	writeMu        sync.Mutex
	txPlain        [2200]byte
	txOut          [2300]byte
}

func (u *seUDPAccel) getConn() net.Conn {
	u.writeMu.Lock()
	c := u.conn
	u.writeMu.Unlock()
	return c
}

func (u *seUDPAccel) getServerPort() uint16 {
	u.writeMu.Lock()
	p := u.serverPort
	u.writeMu.Unlock()
	return p
}

func updateMaxUint64(dst *atomic.Uint64, val uint64) {
	for {
		cur := dst.Load()
		if val <= cur {
			return
		}
		if dst.CompareAndSwap(cur, val) {
			return
		}
	}
}

func (u *seUDPAccel) close() {
	if u == nil {
		return
	}
	if u.closed.CompareAndSwap(false, true) {
		u.ready.Store(false)
		u.writeMu.Lock()
		c := u.conn
		u.conn = nil
		u.writeMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
}

func (u *seUDPAccel) isReady() bool {
	if u == nil || u.closed.Load() || !u.ready.Load() {
		return false
	}
	limit := 20 * time.Second
	if u.fastDetect {
		limit = 18 * time.Second
	}
	return time.Now().UnixNano()-u.lastRxNano.Load() < int64(limit)
}

func trySetUDPBuffers(conn net.Conn, bytes int) {
	type bufSetter interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}
	if s, ok := conn.(bufSetter); ok {
		_ = s.SetReadBuffer(bytes)
		_ = s.SetWriteBuffer(bytes)
	}
}

func (u *seUDPAccel) myTick() uint64 {
	ms := (time.Now().UnixNano() - u.startNano) / int64(time.Millisecond)
	if ms <= 0 {
		return 1
	}
	return uint64(ms)
}

func (u *seUDPAccel) sendFrame(eth []byte) error {
	if u == nil || u.closed.Load() || len(eth) > 2048 {
		return io.ErrClosedPipe
	}

	seq := u.txSeq.Add(1)
	padSize := 0
	extra := 0
	if !u.plainText {
		if len(eth) < 256 {
			padSize = int((seq*31 + uint64(len(eth))) & 0x1F)
		}
		if u.version == 1 {
			extra = 20
		}
	}
	plainLen := 23 + len(eth) + padSize + extra
	if plainLen > len(u.txPlain) {
		return io.ErrShortBuffer
	}

	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if u.closed.Load() || u.conn == nil {
		return io.ErrClosedPipe
	}

	plain := u.txPlain[:plainLen]
	binary.BigEndian.PutUint32(plain[0:4], u.serverCookie)
	binary.BigEndian.PutUint64(plain[4:12], u.myTick())
	binary.BigEndian.PutUint64(plain[12:20], u.serverTick.Load())
	binary.BigEndian.PutUint16(plain[20:22], uint16(len(eth)))
	plain[22] = 0
	copy(plain[23:23+len(eth)], eth)
	if padSize+extra > 0 {
		clear(plain[23+len(eth) : plainLen])
	}

	var out []byte
	if u.plainText {
		out = plain
	} else if u.version >= 2 && u.aeadSend != nil {
		nonce := u.txOut[:12]
		copy(nonce[:4], u.noncePrefix[:4])
		nonce[0] |= 0x01
		binary.BigEndian.PutUint64(nonce[4:12], seq)
		out = u.aeadSend.Seal(u.txOut[:12], nonce, plain, nil)
	} else {
		iv := u.txOut[:20]
		copy(iv[:12], u.noncePrefix[:12])
		binary.BigEndian.PutUint64(iv[12:20], seq)
		var keyIn [40]byte
		copy(keyIn[:20], u.clientKeyV1[:])
		copy(keyIn[20:], iv)
		rc4Key := sha1.Sum(keyIn[:])
		c, err := rc4.NewCipher(rc4Key[:])
		if err != nil {
			return err
		}
		out = u.txOut[:20+plainLen]
		c.XORKeyStream(out[20:], plain)
	}

	_, err := u.conn.Write(out)
	return err
}

func (u *seUDPAccel) decryptPacket(pkt []byte) (uint64, byte, []byte, bool) {
	var plain []byte
	if u.plainText {
		if len(pkt) < 23 {
			return 0, 0, nil, false
		}
		plain = pkt
	} else if u.version >= 2 && u.aeadRecv != nil {
		if len(pkt) < 12+23+16 {
			return 0, 0, nil, false
		}
		p, err := u.aeadRecv.Open(pkt[12:12], pkt[:12], pkt[12:], nil)
		if err != nil || len(p) < 23 {
			return 0, 0, nil, false
		}
		plain = p
	} else {
		if len(pkt) < 20+23+20 {
			return 0, 0, nil, false
		}
		var keyIn [40]byte
		copy(keyIn[:20], u.serverKeyV1[:])
		copy(keyIn[20:], pkt[:20])
		rc4Key := sha1.Sum(keyIn[:])
		c, err := rc4.NewCipher(rc4Key[:])
		if err != nil {
			return 0, 0, nil, false
		}
		plain = pkt[20:]
		c.XORKeyStream(plain, plain)
		verify := plain[len(plain)-20:]
		for _, b := range verify {
			if b != 0 {
				return 0, 0, nil, false
			}
		}
		plain = plain[:len(plain)-20]
	}

	cookie := binary.BigEndian.Uint32(plain[0:4])
	if cookie != u.clientCookie {
		return 0, 0, nil, false
	}
	srvTick := binary.BigEndian.Uint64(plain[4:12])
	yourTick := binary.BigEndian.Uint64(plain[12:20])
	dataSize := int(binary.BigEndian.Uint16(plain[20:22]))
	compressFlag := plain[22]
	if 23+dataSize > len(plain) {
		return 0, 0, nil, false
	}

	prevSrvTick := u.serverTick.Load()
	if srvTick < prevSrvTick && (prevSrvTick-srvTick) >= 30000 {
		return 0, 0, nil, false
	}
	updateMaxUint64(&u.serverTick, srvTick)
	updateMaxUint64(&u.lastRecvMyTick, yourTick)

	return srvTick, compressFlag, plain[23 : 23+dataSize], true
}

type sstpSession struct {
	s           *stack.Stack
	rawConn     net.Conn
	tlsConn     *tls.Conn
	writeMu     sync.Mutex
	bw          *bufio.Writer
	dead        chan struct{}
	markDead    func()
	isSoftEther bool
	myMAC       [6]byte
	gwMAC       atomic.Value
	dhcpDNS     [4]byte
	hasDHCPDNS  atomic.Bool

	seSlotKey        string
	seHost           string
	seSNIHost        string
	seActivePort     net.Port
	seSessionKey     []byte
	seMaxConns       int
	seKATimeout      time.Duration
	seFrameHandler   func(eth []byte)
	seLastRxNano     atomic.Int64
	seLastActiveNano atomic.Int64
	seMgrOnce        sync.Once
	seHealCh         chan struct{}
	sePipesMu        sync.RWMutex
	sePipes          []*sePipe
	seTxRR           atomic.Uint64
	seUDP            *seUDPAccel
	seUDPOnly        bool
	seRoamGen        uint64
	seRetiring       atomic.Bool

	dotMu   sync.Mutex
	dotConn *tls.Conn
}

func (sess *sstpSession) closeDoT() {
	sess.dotMu.Lock()
	if sess.dotConn != nil {
		_ = sess.dotConn.Close()
		sess.dotConn = nil
	}
	sess.dotMu.Unlock()
}

func (sess *sstpSession) closeAllSEPipes() {
	sess.sePipesMu.Lock()
	pipes := sess.sePipes
	sess.sePipes = nil
	sess.sePipesMu.Unlock()
	for _, p := range pipes {
		p.close()
	}
}

func (sess *sstpSession) addSEPipe(p *sePipe) int {
	sess.sePipesMu.Lock()
	defer sess.sePipesMu.Unlock()
	if !isAlive(sess) {
		p.close()
		return len(sess.sePipes)
	}
	sess.sePipes = append(sess.sePipes, p)
	return len(sess.sePipes)
}

func (sess *sstpSession) activeSEPipeCount() int {
	sess.sePipesMu.RLock()
	n := len(sess.sePipes)
	sess.sePipesMu.RUnlock()
	return n
}

func (sess *sstpSession) removeSEPipe(target *sePipe) {
	target.close()
	sess.sePipesMu.Lock()
	for i, p := range sess.sePipes {
		if p == target {
			sess.sePipes = append(sess.sePipes[:i], sess.sePipes[i+1:]...)
			break
		}
	}
	remaining := len(sess.sePipes)
	sess.sePipesMu.Unlock()

	if remaining == 0 {
		if sess.markDead != nil {
			sess.markDead()
		}
		return
	}
	if sess.seHealCh != nil {
		select {
		case sess.seHealCh <- struct{}{}:
		default:
		}
	}
}

func (sess *sstpSession) pickActiveSETxPipe() *sePipe {
	sess.sePipesMu.RLock()
	defer sess.sePipesMu.RUnlock()
	n := len(sess.sePipes)
	if n == 0 {
		return nil
	}
	start := int(sess.seTxRR.Add(1) % uint64(n))
	for i := 0; i < n; i++ {
		p := sess.sePipes[(start+i)%n]
		if !p.closed.Load() && (p.direction == 0 || p.direction == 2) {
			return p
		}
	}
	for i := 0; i < n; i++ {
		p := sess.sePipes[(start+i)%n]
		if !p.closed.Load() {
			return p
		}
	}
	return nil
}

func (sess *sstpSession) snapshotActiveSETxPipes(dst []*sePipe) []*sePipe {
	sess.sePipesMu.RLock()
	for _, p := range sess.sePipes {
		if !p.closed.Load() && (p.direction == 0 || p.direction == 2) {
			dst = append(dst, p)
		}
	}
	if len(dst) == 0 {
		for _, p := range sess.sePipes {
			if !p.closed.Load() {
				dst = append(dst, p)
			}
		}
	}
	sess.sePipesMu.RUnlock()
	return dst
}

func ipv4FlowHash(ip []byte) uint32 {
	if len(ip) < 20 || (ip[0]>>4) != 4 {
		return 0
	}
	h := binary.BigEndian.Uint32(ip[16:20])
	ihl := int(ip[0]&0x0f) * 4
	if (ip[9] == 6 || ip[9] == 17) && len(ip) >= ihl+4 {
		h ^= binary.BigEndian.Uint32(ip[ihl : ihl+4])
	}
	return h ^ (h >> 16)
}

type dnsEntry struct {
	ip     []byte
	expire time.Time
}

var (
	sessMu           sync.Mutex
	slotLocks        sync.Map
	sessPool         = make(map[string]*sstpSession)
	fastSessMap      sync.Map
	dnsCache         sync.Map
	failCache        sync.Map
	vgDeadPortCache  sync.Map
	slotBackoff      sync.Map
	sslHintPortCache sync.Map
	tlsSessionCache  = tls.NewLRUClientSessionCache(1024)
	vgProbeSem       = make(chan struct{}, 24)
	sessRR           atomic.Uint64
)

func init() {
	prewarm := map[string][]byte{
		"dns.msftncsi.com":              {131, 107, 255, 255},
		"connectivitycheck.gstatic.com": {142, 250, 190, 78},
		"cp.cloudflare.com":             {104, 16, 132, 229},
		"captive.apple.com":             {17, 253, 144, 10},
	}
	farFuture := time.Now().Add(24 * time.Hour)
	for host, ip := range prewarm {
		dnsCache.Store(host, dnsEntry{ip: ip, expire: farFuture})
	}

	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			now := time.Now()
			dnsCache.Range(func(k, v any) bool {
				if entry, ok := v.(dnsEntry); ok && now.After(entry.expire) {
					dnsCache.Delete(k)
				}
				return true
			})
			slotBackoff.Range(func(k, v any) bool {
				if t, ok := v.(time.Time); ok && now.Sub(t) > 2*time.Minute {
					slotBackoff.Delete(k)
				}
				return true
			})
			failCache.Range(func(k, v any) bool {
				if t, ok := v.(time.Time); ok && now.Sub(t) > 20*time.Second {
					failCache.Delete(k)
				}
				return true
			})
			vgDeadPortCache.Range(func(k, v any) bool {
				if t, ok := v.(time.Time); ok && now.Sub(t) > 60*time.Second {
					vgDeadPortCache.Delete(k)
				}
				return true
			})
		}
	}()
}

func trySetTCPNoDelay(conn net.Conn) {
	type noDelaySetter interface {
		SetNoDelay(bool) error
	}
	if nd, ok := conn.(noDelaySetter); ok {
		_ = nd.SetNoDelay(true)
	}
}

func RunWithWatchdog(conn net.Conn, timeout time.Duration, fn func() error) error {
	timer := time.AfterFunc(timeout, func() {
		_ = conn.Close()
	})
	err := fn()
	if !timer.Stop() {
		_ = conn.Close()
		if err == nil {
			return context.DeadlineExceeded
		}
		return stderrors.Join(context.DeadlineExceeded, err)
	}
	return err
}

func acquireProbeSlot(ctx context.Context) error {
	select {
	case vgProbeSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseProbeSlot() {
	<-vgProbeSem
}

func isDeadPort(addr string) bool {
	if v, ok := vgDeadPortCache.Load(addr); ok {
		if time.Since(v.(time.Time)) < 20*time.Second {
			return true
		}
		vgDeadPortCache.Delete(addr)
	}
	return false
}

func markDeadPort(addr string) {
	vgDeadPortCache.Store(addr, time.Now())
}

func buildCompatTLSConfig(host string) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ClientSessionCache: tlsSessionCache,
	}
}

func isAlive(sess *sstpSession) bool {
	if sess == nil {
		return false
	}
	select {
	case <-sess.dead:
		return false
	default:
		return true
	}
}

func getAliveSlot(slotKey string) *sstpSession {
	if v, ok := fastSessMap.Load(slotKey); ok && v != nil {
		s := v.(*sstpSession)
		if isAlive(s) {
			return s
		}
		fastSessMap.Delete(slotKey)
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	if existing, ok := sessPool[slotKey]; ok && isAlive(existing) {
		fastSessMap.Store(slotKey, existing)
		return existing
	}
	delete(sessPool, slotKey)
	return nil
}

func tryReuseExistingSession(baseKey, slotKey string) *sstpSession {
	if s := getAliveSlot(slotKey); s != nil {
		return s
	}
	if strings.HasSuffix(slotKey, "#0") {
		if s := getAliveSlot(baseKey + "#1"); s != nil {
			return s
		}
	}
	return nil
}

func bindSlotSession(baseKey, slotKey string, sess *sstpSession) {
	if sess == nil {
		return
	}
	sessMu.Lock()
	sessPool[slotKey] = sess
	sessMu.Unlock()
	fastSessMap.Store(slotKey, sess)
}

func unbindSlotSession(baseKey, slotKey string, sess *sstpSession) {
	sessMu.Lock()
	if cur, ok := sessPool[slotKey]; ok && cur == sess {
		delete(sessPool, slotKey)
	}
	if cur, ok := fastSessMap.Load(slotKey); ok && cur == sess {
		fastSessMap.Delete(slotKey)
	}
	sessMu.Unlock()
}

func hasAnyAliveSlot(baseKey string) bool {
	return getAliveSlot(baseKey+"#0") != nil || getAliveSlot(baseKey+"#1") != nil
}

func isProbeTestDomain(targetDest net.Destination) bool {
	if !targetDest.Address.Family().IsDomain() {
		return false
	}
	d := strings.ToLower(targetDest.Address.Domain())
	return strings.Contains(d, "msftconnecttest") ||
		strings.Contains(d, "msftncsi") ||
		strings.Contains(d, "gstatic.com") ||
		strings.Contains(d, "cp.cloudflare.com") ||
		strings.Contains(d, "captive.apple.com")
}

func isVPNGateServer(server *protocol.ServerSpec) bool {
	if server == nil || server.User == nil || server.User.Account == nil {
		return false
	}
	if acc, ok := server.User.Account.(*Account); ok {
		u := strings.ToLower(strings.TrimSpace(acc.Username))
		if u == "vpn" || u == "vpngate" {
			pw := strings.ToLower(strings.TrimSpace(acc.Password))
			baseKey := server.Destination.String()
			if pw == "ssludp" || strings.HasPrefix(pw, "ssludp:") {
				ovpnProtoCache.Store(baseKey, "softether-ssl-udp")
				if strings.HasPrefix(pw, "ssludp:") {
					if p, err := strconv.Atoi(strings.TrimPrefix(pw, "ssludp:")); err == nil && p > 0 && p <= 65535 {
						sslHintPortCache.Store(baseKey, uint16(p))
					}
				}
			} else if pw == "ssl" || pw == "softether" {
				ovpnProtoCache.Store(baseKey, "softether-ssl")
			} else if strings.HasPrefix(pw, "ssl:") {
				ovpnProtoCache.Store(baseKey, "softether-ssl")
				if p, err := strconv.Atoi(strings.TrimPrefix(pw, "ssl:")); err == nil && p > 0 && p <= 65535 {
					sslHintPortCache.Store(baseKey, uint16(p))
				}
			} else if pw == "sstp" {
				ovpnProtoCache.Store(baseKey, "ms-sstp")
			} else {
				cacheOVPNFromPassword(baseKey, acc.Password)
			}
			return true
		}
	}
	return false
}

func dialTLSWatchdog(tunnelCtx context.Context, dialer internet.Dialer, dest net.Destination, sniHost string, timeout time.Duration) (net.Conn, *tls.Conn, error) {
	addrStr := dest.String()
	if isDeadPort(addrStr) {
		return nil, nil, fmt.Errorf("端口 %s 处于死节点冷却期", addrStr)
	}
	if err := acquireProbeSlot(tunnelCtx); err != nil {
		return nil, nil, err
	}
	defer releaseProbeSlot()

	rawConn, err := dialer.Dial(tunnelCtx, dest)
	if err != nil {
		if tunnelCtx.Err() == nil && !stderrors.Is(err, context.DeadlineExceeded) {
			markDeadPort(addrStr)
		}
		return nil, nil, err
	}
	trySetTCPNoDelay(rawConn)

	tlsConn := tls.Client(rawConn, buildCompatTLSConfig(sniHost))
	if err := RunWithWatchdog(rawConn, timeout, func() error {
		return tlsConn.Handshake()
	}); err != nil {
		_ = rawConn.Close()
		if tunnelCtx.Err() == nil && !stderrors.Is(err, context.DeadlineExceeded) {
			markDeadPort(addrStr)
		}
		return nil, nil, err
	}
	return rawConn, tlsConn, nil
}

func dialTLSSerialCandidate(tunnelCtx context.Context, dialer internet.Dialer, serverDest net.Destination, sniHost string) (net.Conn, *tls.Conn, net.Port, error) {
	candidates := []net.Port{serverDest.Port}
	addCand := func(p net.Port) {
		for _, exist := range candidates {
			if exist == p {
				return
			}
		}
		candidates = append(candidates, p)
	}

	if hint, ok := sslHintPortCache.Load(serverDest.String()); ok {
		addCand(net.Port(hint.(uint16)))
	}
	if serverDest.Port == 443 {
		addCand(5555)
		addCand(992)
		addCand(1194)
	}

	if len(candidates) == 1 {
		raw, tc, err := dialTLSWatchdog(tunnelCtx, dialer, net.TCPDestination(serverDest.Address, candidates[0]), sniHost, 6500*time.Millisecond)
		return raw, tc, candidates[0], err
	}

	raceCtx, raceCancel := context.WithCancel(tunnelCtx)
	defer raceCancel()

	type dialRes struct {
		raw  net.Conn
		tc   *tls.Conn
		port net.Port
		err  error
	}
	resCh := make(chan dialRes, len(candidates))
	firstFailed := make(chan struct{})
	var winOnce, failOnce sync.Once

	launch := func(p net.Port, timeout time.Duration, isFirst bool) {
		dest := net.TCPDestination(serverDest.Address, p)
		raw, tc, err := dialTLSWatchdog(raceCtx, dialer, dest, sniHost, timeout)
		if err != nil {
			if isFirst {
				failOnce.Do(func() { close(firstFailed) })
			}
			resCh <- dialRes{port: p, err: err}
			return
		}
		won := false
		winOnce.Do(func() {
			won = true
			raceCancel()
			resCh <- dialRes{raw: raw, tc: tc, port: p}
		})
		if !won {
			_ = raw.Close()
			resCh <- dialRes{port: p, err: context.Canceled}
		}
	}

	go launch(candidates[0], 6500*time.Millisecond, true)

	go func() {
		select {
		case <-time.After(2000 * time.Millisecond):
		case <-firstFailed:
		case <-raceCtx.Done():
			return
		}
		for _, p := range candidates[1:] {
			go launch(p, 5500*time.Millisecond, false)
		}
	}()

	var lastErr error
	for i := 0; i < len(candidates); i++ {
		select {
		case <-tunnelCtx.Done():
			return nil, nil, serverDest.Port, tunnelCtx.Err()
		case r := <-resCh:
			if r.err == nil && r.tc != nil {
				return r.raw, r.tc, r.port, nil
			}
			lastErr = r.err
		}
	}
	return nil, nil, serverDest.Port, lastErr
}

func getSlotMutex(slotKey string) *sync.Mutex {
	val, _ := slotLocks.LoadOrStore(slotKey, &sync.Mutex{})
	return val.(*sync.Mutex)
}

func (sess *sstpSession) writeFrame(data []byte) error {
	sess.writeMu.Lock()
	defer sess.writeMu.Unlock()
	if sess.tlsConn != nil {
		_ = sess.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		defer sess.tlsConn.SetWriteDeadline(time.Time{})
	}
	_, err := sess.bw.Write(data)
	if err == nil {
		err = sess.bw.Flush()
	}
	return err
}

func (sess *sstpSession) writeSoftEtherFrames(ethFrames [][]byte) error {
	if sess.seUDPOnly {
		if sess.seUDP == nil || !sess.seUDP.isReady() {
			return io.ErrClosedPipe
		}
		for _, f := range ethFrames {
			if err := sess.seUDP.sendFrame(f); err != nil {
				return err
			}
		}
		return nil
	}
	p := sess.pickActiveSETxPipe()
	if p == nil {
		return io.ErrClosedPipe
	}
	return p.writeSoftEtherFrames(ethFrames)
}

func (sess *sstpSession) sendPPPControl(proto uint16, data []byte) {
	total := 8 + len(data)
	if total > 0x3FFF {
		return
	}
	pkt := make([]byte, total)
	pkt[0], pkt[1] = 0x10, 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[4], pkt[5] = 0xff, 0x03
	binary.BigEndian.PutUint16(pkt[6:8], proto)
	copy(pkt[8:], data)
	_ = sess.writeFrame(pkt)
}

func getOrCreateSSTPSession(ctx context.Context, serverDest net.Destination, targetDest net.Destination, dialer internet.Dialer) (*sstpSession, error) {
	baseKey := serverDest.String()
	s0 := getAliveSlot(baseKey + "#0")
	s1 := getAliveSlot(baseKey + "#1")

	if s0 != nil && s0.isSoftEther {
		if s0.seUDPOnly && (s0.seUDP == nil || !s0.seUDP.isReady()) {
			s0.markDead()
			s0 = nil
		} else {
			if !isProbeTestDomain(targetDest) {
				s0.ensureSEElasticManager(serverDest, dialer)
			}
			return s0, nil
		}
	}

	if s0 != nil && s1 != nil {
		if (sessRR.Add(1) & 1) == 0 {
			return s0, nil
		}
		return s1, nil
	}

	if s0 != nil {
		if !isProbeTestDomain(targetDest) {
			slot1Key := baseKey + "#1"
			if bt, ok := slotBackoff.Load(slot1Key); !ok || time.Since(bt.(time.Time)) > 45*time.Second {
				go func() {
					_, _ = ovpnDialSF.Do(slot1Key+"|bg", func() (*sstpSession, error) {
						if existing := getAliveSlot(slot1Key); existing != nil {
							return existing, nil
						}
						sess, err := dialSlotSession(context.Background(), serverDest, dialer, baseKey, slot1Key, true)
						if err != nil {
							slotBackoff.Store(slot1Key, time.Now())
						}
						return sess, err
					})
				}()
			}
		}
		return s0, nil
	}

	if s1 != nil {
		return s1, nil
	}

	slot0Key := baseKey + "#0"
	sess, err := ovpnDialSF.Do(slot0Key+"|main", func() (*sstpSession, error) {
		if existing := tryReuseExistingSession(baseKey, slot0Key); existing != nil {
			return existing, nil
		}
		return dialSlotSession(ctx, serverDest, dialer, baseKey, slot0Key, false)
	})
	if err == nil && sess != nil && sess.isSoftEther && !isProbeTestDomain(targetDest) {
		sess.ensureSEElasticManager(serverDest, dialer)
	}
	return sess, err
}

func newGVisorStack(mtu uint32) (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sackEnabled := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabled)
	delayEnabled := tcpip.TCPDelayEnabled(false)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &delayEnabled)
	ccOpt := tcpip.CongestionControlOption("cubic")
	if ccErr := s.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt); ccErr != nil {
		errors.LogWarning(context.Background(), fmt.Sprintf("[gVisor] 启用 Cubic 失败: %v", ccErr))
	}
	rackOpt := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rackOpt)
	minRTO := tcpip.TCPMinRTOOption(300 * time.Millisecond)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &minRTO)

	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 32768, Default: 2 * 1024 * 1024, Max: 4 * 1024 * 1024}
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 32768, Default: 2 * 1024 * 1024, Max: 4 * 1024 * 1024}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)
	modOpt := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modOpt)

	ep := channel.New(8192, mtu, "")
	if tcpipErr := s.CreateNIC(1, ep); tcpipErr != nil {
		s.Close()
		return nil, nil, fmt.Errorf("gVisor NIC 创建失败: %v", tcpipErr)
	}
	return s, ep, nil
}

func recordNodeFailureIfNeeded(baseKey string, isBackground bool, err error) {
	if isBackground || stderrors.Is(err, context.Canceled) || errors.Cause(err) == context.Canceled {
		return
	}
	if !hasAnyAliveSlot(baseKey) {
		failCache.Store(baseKey, time.Now())
	}
}

func dialSlotSession(ctx context.Context, serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, isBackground bool) (*sstpSession, error) {
	if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
		return existing, nil
	}

	mu := getSlotMutex(slotKey)
	mu.Lock()
	defer mu.Unlock()

	if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
		return existing, nil
	}

	if !isBackground {
		if failTime, ok := failCache.Load(baseKey); ok {
				if time.Since(failTime.(time.Time)) < 2*time.Second {
						return nil, fmt.Errorf("节点 %s 处于失败冷却中", baseKey)
				}
				failCache.Delete(baseKey)
		}
	}

	bgCtx := context.Background()
	pCached, _ := ovpnProtoCache.Load(baseKey)
	ovpnCfg := getOrDefaultOVPNConfig(baseKey)

	if ovpnCfg.mode == "tcp" {
		sess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, false, 12*time.Second)
		if ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-tcp")
			return sess, nil
		}
		recordNodeFailureIfNeeded(baseKey, isBackground, ovpnErr)
		return nil, ovpnErr
	}
	if ovpnCfg.mode == "udp" || pCached == "openvpn-udp" {
		sess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, true, 12*time.Second)
		if ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-udp")
			return sess, nil
		}
		errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate-OVPN-UDP] %s 失败: %v", serverDest.String(), ovpnErr))
		recordNodeFailureIfNeeded(baseKey, isBackground, ovpnErr)
		return nil, ovpnErr
	}

	isDedicatedOVPNPort := serverDest.Port != 443 && serverDest.Port != 995 && serverDest.Port != 5555 && serverDest.Port != 992
	if pCached == "openvpn-tcp" || (pCached == nil && isDedicatedOVPNPort) {
		sess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, false, 6*time.Second)
		if ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-tcp")
			return sess, nil
		}
		if isDedicatedOVPNPort {
			recordNodeFailureIfNeeded(baseKey, isBackground, ovpnErr)
			return nil, ovpnErr
		}
	}

	if pCached == "softether-ssl" || pCached == "softether-ssl-udp" {
		enableUDP := pCached == "softether-ssl-udp"
		sess, _, seErr := dialSoftEtherNativeSession(serverDest, dialer, baseKey, slotKey, 0, enableUDP)
		if seErr == nil {
			return sess, nil
		}
		tag := "VPNGate-SSL"
		if enableUDP {
			tag = "VPNGate-SSL-UDP"
		}
		errors.LogWarning(bgCtx, fmt.Sprintf("[%s] %s 失败（禁止回落）: %v", tag, serverDest.String(), seErr))
		recordNodeFailureIfNeeded(baseKey, isBackground, seErr)
		return nil, seErr
	}

	sstpSess, reachablePort, tlsReachable, sstpErr := dialMSSSTPSessionWithHint(serverDest, dialer, baseKey, slotKey)
	if sstpErr == nil {
		ovpnProtoCache.Store(baseKey, "ms-sstp")
		return sstpSess, nil
	}

	if tlsReachable {
		errors.LogInfo(bgCtx, fmt.Sprintf("[VPNGate] 端口 %d TLS 可达但非 SSTP (%v)，切换 SoftEther-SSL", reachablePort, sstpErr))
		seSess, _, seErr := dialSoftEtherNativeSession(serverDest, dialer, baseKey, slotKey, reachablePort, false)
		if seErr == nil {
			ovpnProtoCache.Store(baseKey, "softether-ssl")
			return seSess, nil
		}
		errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate-SSL] %s:%d 失败: %v", serverDest.Address.String(), reachablePort, seErr))
		recordNodeFailureIfNeeded(baseKey, isBackground, seErr)
		return nil, seErr
	} else {
		errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate-SSL/SSTP] %s 全候选端口 TLS 均不可达: %v", baseKey, sstpErr))
	}

	if ovpnCfg.tcpPort > 0 && net.Port(ovpnCfg.tcpPort) != serverDest.Port {
		if ovpnSess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, false, 5000*time.Millisecond); ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-tcp")
			return ovpnSess, nil
		}
	}

	err := fmt.Errorf("节点 %s 全协议 (SSTP/SSL/OVPN) 握手均未就绪", baseKey)
	recordNodeFailureIfNeeded(baseKey, isBackground, err)
	return nil, err
}

func dialMSSSTPSession(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string) (*sstpSession, error) {
	sess, _, _, err := dialMSSSTPSessionWithHint(serverDest, dialer, baseKey, slotKey)
	return sess, err
}

func dialMSSSTPSessionWithHint(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string) (*sstpSession, net.Port, bool, error) {
	bgCtx := context.Background()
	connCtx, connCancel := context.WithCancel(bgCtx)
	var handshakeSucceeded atomic.Bool
	defer func() {
		if !handshakeSucceeded.Load() {
			connCancel()
		}
	}()

	host := serverDest.Address.String()
	sniHost := host
	if serverDest.Address.Family().IsIP() {
		sniHost = ""
	}

	rawConn, tlsConn, activePort, err := dialTLSSerialCandidate(connCtx, dialer, serverDest, sniHost)
	if err != nil {
		return nil, 0, false, err
	}

	var certHash [32]byte
	if peers := tlsConn.ConnectionState().PeerCertificates; len(peers) > 0 {
		certHash = sha256.Sum256(peers[0].Raw)
	}

	b := make([]byte, 16)
	_, _ = rand.Read(b)
	guid := fmt.Sprintf("{%08X-%04X-%04X-%04X-%012X}",
		binary.BigEndian.Uint32(b[0:4]),
		binary.BigEndian.Uint16(b[4:6]),
		binary.BigEndian.Uint16(b[6:8]),
		binary.BigEndian.Uint16(b[8:10]),
		b[10:16])

	serviceGUID := "{BA195980-CD49-458b-9E23-C84EE0ADCD75}"
	sstpReq := fmt.Sprintf("SSTP_DUPLEX_POST /sra_%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 18446744073709551615\r\nSSTPCORRELATIONID: %s\r\n\r\n", serviceGUID, host, guid)

	br := bufio.NewReaderSize(tlsConn, 262144)
	var statusLine string
	httpErr := RunWithWatchdog(rawConn, 4500*time.Millisecond, func() error {
		if _, wErr := tlsConn.Write([]byte(sstpReq)); wErr != nil {
			return wErr
		}
		var rErr error
		statusLine, rErr = br.ReadString('\n')
		return rErr
	})

	if httpErr != nil {
		_ = rawConn.Close()
		return nil, activePort, true, fmt.Errorf("SSTP HTTP 无响应/EOF: %w", httpErr)
	}
	if !strings.Contains(statusLine, "200") {
		_ = rawConn.Close()
		return nil, activePort, true, fmt.Errorf("SSTP 非 200 (%s)", strings.TrimSpace(statusLine))
	}

	headerErr := RunWithWatchdog(rawConn, 3500*time.Millisecond, func() error {
		for {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				return rErr
			}
			if line == "\r\n" || line == "\n" {
				return nil
			}
		}
	})
	if headerErr != nil {
		_ = rawConn.Close()
		return nil, activePort, true, headerErr
	}

	s, ep, err := newGVisorStack(1360)
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, false, err
	}

	sess := &sstpSession{
		s:       s,
		rawConn: rawConn,
		tlsConn: tlsConn,
		bw:      bufio.NewWriterSize(tlsConn, 262144),
		dead:    make(chan struct{}),
	}

	_ = sess.writeFrame([]byte{
		0x10, 0x01, 0x00, 0x0e,
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x01, 0x00, 0x06,
		0x00, 0x01,
	})

	var lastRxNano, lastActiveNano atomic.Int64
	nowNano := time.Now().UnixNano()
	lastRxNano.Store(nowNano)
	lastActiveNano.Store(nowNano)

	ipReady := make(chan tcpip.Address, 1)
	var once sync.Once
	var deadOnce sync.Once
	markDead := func() {
		deadOnce.Do(func() {
			close(sess.dead)
			unbindSlotSession(baseKey, slotKey, sess)
			connCancel()
			_ = rawConn.Close()
			s.Close()
			go sess.closeDoT()
		})
	}
	sess.markDead = markDead

	go func() {
		defer markDead()
		var hdr [4]byte
		rxBuf := make([]byte, 16384)
		papSent := false
		connSent := false
		var serverNonce [32]byte
		sendCallConnected := func() {
			if connSent {
				return
			}
			connSent = true
			connMsg := make([]byte, 112)
			connMsg[0], connMsg[1], connMsg[3] = 0x10, 0x01, 112
			connMsg[5], connMsg[7], connMsg[9], connMsg[11] = 0x04, 0x01, 0x03, 104
			connMsg[15] = 0x02
			copy(connMsg[16:48], serverNonce[:])
			copy(connMsg[48:80], certHash[:])
			_ = sess.writeFrame(connMsg)
		}

		for {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			lastRxNano.Store(time.Now().UnixNano())
			length := int(binary.BigEndian.Uint16(hdr[2:4]) & 0x3FFF)
			if length < 4 || length-4 > len(rxBuf) {
				continue
			}
			payload := rxBuf[:length-4]
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			if (hdr[1] & 0x01) != 0 {
				if len(payload) < 2 {
					continue
				}
				msgType := binary.BigEndian.Uint16(payload[0:2])
				if msgType == 0x0002 {
					if len(payload) >= 44 {
						copy(serverNonce[:], payload[12:44])
					}
					sess.sendPPPControl(0xc021, []byte{0x01, 0x01, 0x00, 0x04})
				} else if msgType == 0x0008 {
					_ = sess.writeFrame([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x09, 0x00, 0x00})
				} else if msgType == 0x0005 || msgType == 0x0006 {
					return
				}
				continue
			}
			p := payload
			if len(p) >= 2 && p[0] == 0xff && p[1] == 0x03 {
				p = p[2:]
			}
			if len(p) < 2 {
				continue
			}
			proto := binary.BigEndian.Uint16(p[0:2])
			pppData := p[2:]
			if len(pppData) < 4 {
				continue
			}
			pppLen := int(binary.BigEndian.Uint16(pppData[2:4]))
			if pppLen >= 4 && pppLen <= len(pppData) {
				pppData = pppData[:pppLen]
			}

			switch proto {
			case 0xc021:
				code := pppData[0]
				id := pppData[1]
				if code == 0x01 {
					opts := pppData[4:]
					needNakPAP := false
					var rejectOpts []byte
					for len(opts) >= 2 {
						optType := opts[0]
						optLen := int(opts[1])
						if optLen < 2 || optLen > len(opts) {
							break
						}
						if optType == 0x03 && optLen >= 4 {
							if binary.BigEndian.Uint16(opts[2:4]) != 0xc023 {
								needNakPAP = true
							}
						} else if optType != 0x01 && optType != 0x03 && optType != 0x05 {
							rejectOpts = append(rejectOpts, opts[:optLen]...)
						}
						opts = opts[optLen:]
					}
					if len(rejectOpts) > 0 {
						rej := make([]byte, 4+len(rejectOpts))
						rej[0], rej[1] = 0x04, id
						binary.BigEndian.PutUint16(rej[2:4], uint16(len(rej)))
						copy(rej[4:], rejectOpts)
						sess.sendPPPControl(0xc021, rej)
					} else if needNakPAP {
						sess.sendPPPControl(0xc021, []byte{0x03, id, 0x00, 0x08, 0x03, 0x04, 0xc0, 0x23})
					} else {
						sess.sendPPPControl(0xc021, append([]byte{0x02}, pppData[1:]...))
						if !papSent {
							papSent = true
							sess.sendPPPControl(0xc023, []byte{0x01, 0x01, 0x00, 0x0c, 0x03, 'v', 'p', 'n', 0x03, 'v', 'p', 'n'})
						}
					}
				} else if code == 0x02 && !papSent {
					papSent = true
					sess.sendPPPControl(0xc023, []byte{0x01, 0x01, 0x00, 0x0c, 0x03, 'v', 'p', 'n', 0x03, 'v', 'p', 'n'})
				} else if code == 0x09 {
					sess.sendPPPControl(0xc021, append([]byte{0x0a}, pppData[1:]...))
				}
			case 0xc023:
				if pppData[0] == 0x02 {
					sess.sendPPPControl(0x8021, []byte{0x01, 0x01, 0x00, 0x0a, 0x03, 0x06, 0, 0, 0, 0})
				} else if pppData[0] == 0x03 {
					return
				}
			case 0x8021:
				code := pppData[0]
				id := pppData[1]
				if code == 0x01 {
					sess.sendPPPControl(0x8021, append([]byte{0x02}, pppData[1:]...))
				} else if code == 0x03 && len(pppData) >= 10 {
					ip := pppData[6:10]
					sess.sendPPPControl(0x8021, []byte{0x01, id + 1, 0x00, 0x0a, 0x03, 0x06, ip[0], ip[1], ip[2], ip[3]})
				} else if code == 0x02 && len(pppData) >= 10 {
					sendCallConnected()
					addr := tcpip.AddrFromSlice(pppData[6:10])
					once.Do(func() {
						errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate] 隧道就绪 (%s) | 协议: MS-SSTP | 端口: %d | IP: %s", slotKey, activePort, addr.String()))
						ipReady <- addr
					})
				}
			case 0x0021:
				if len(pppData) >= 20 {
					if tot := int(binary.BigEndian.Uint16(pppData[2:4])); tot >= 20 && tot <= len(pppData) {
						pppData = pppData[:tot]
					}
					lastActiveNano.Store(time.Now().UnixNano())
					clampIPv4TCPMSSInPlace(pppData, 1320)
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
						Payload: buffer.MakeWithData(pppData),
					})
					ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
					pkt.DecRef()
				}
			}
		}
	}()

	go func() {
		defer markDead()
		var sstpHdr [8]byte
		sstpHdr[0], sstpHdr[1] = 0x10, 0x00
		sstpHdr[4], sstpHdr[5] = 0xff, 0x03
		sstpHdr[6], sstpHdr[7] = 0x00, 0x21

		writeOnePacket := func(pkt *stack.PacketBuffer) error {
			view := pkt.ToView()
			data := view.AsSlice()
			total := 8 + len(data)
			if total > 0x3FFF {
				view.Release()
				pkt.DecRef()
				return nil
			}
			clampIPv4TCPMSSInPlace(data, 1320)
			binary.BigEndian.PutUint16(sstpHdr[2:4], uint16(total))
			_, err := sess.bw.Write(sstpHdr[:])
			if err == nil {
				_, err = sess.bw.Write(data)
			}
			view.Release()
			pkt.DecRef()
			return err
		}

		for {
			pkt := ep.ReadContext(bgCtx)
			if pkt == nil {
				return
			}
			lastActiveNano.Store(time.Now().UnixNano())
			sess.writeMu.Lock()
			_ = tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
			err := writeOnePacket(pkt)
			for i := 0; i < 128 && err == nil; i++ {
				nextPkt := ep.Read()
				if nextPkt == nil {
					break
				}
				err = writeOnePacket(nextPkt)
			}
			if err == nil {
				err = sess.bw.Flush()
			}
			_ = tlsConn.SetWriteDeadline(time.Time{})
			sess.writeMu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	go func() {
		defer markDead()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				now := time.Now().UnixNano()
				if now-lastRxNano.Load() > int64(45*time.Second) || now-lastActiveNano.Load() > int64(600*time.Second) {
					return
				}
				if err := sess.writeFrame([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00}); err != nil {
					return
				}
			}
		}
	}()

	var localIP tcpip.Address
	select {
	case localIP = <-ipReady:
	case <-sess.dead:
		markDead()
		return nil, activePort, false, fmt.Errorf("SSTP 握手中被服务端断开")
	case <-time.After(5500 * time.Millisecond):
		markDead()
		return nil, activePort, false, fmt.Errorf("SSTP PPP/IPCP 协商超时")
	}

	_ = s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localIP, PrefixLen: 8},
	}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	handshakeSucceeded.Store(true)
	slotBackoff.Delete(slotKey)
	bindSlotSession(baseKey, slotKey, sess)
	return sess, activePort, false, nil
}

const (
	seTypeInt    uint32 = 0
	seTypeData   uint32 = 1
	seTypeStr    uint32 = 2
	seTypeUniStr uint32 = 3
	seTypeInt64  uint32 = 4
)

var seErrorNames = map[uint32]string{
	1: "connect failed", 2: "server is not VPN", 3: "disconnected", 4: "protocol error",
	7: "auth type not supported", 8: "hub not found", 9: "authentication failed",
	10: "hub stopping", 11: "session removed", 12: "access denied", 13: "session timeout",
	14: "invalid protocol", 15: "too many connection", 16: "hub is busy",
	20: "too many user session", 23: "internal error", 33: "not supported",
	63: "too many user", 105: "server can't accept", 109: "ip address denied",
}

func formatSEError(code uint32) error {
	if name, ok := seErrorNames[code]; ok {
		return fmt.Errorf("server error %d (%s)", code, name)
	}
	return fmt.Errorf("server error %d", code)
}

func softEtherSHA0(data []byte) [20]byte {
	h := [5]uint32{0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}
	msg := append([]byte(nil), data...)
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0x00)
	}
	msg = binary.BigEndian.AppendUint64(msg, uint64(len(data))*8)

	var w [80]uint32
	for off := 0; off < len(msg); off += 64 {
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(msg[off+i*4:])
		}
		for i := 16; i < 80; i++ {
			w[i] = w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]
		}
		a, b, c, d, e := h[0], h[1], h[2], h[3], h[4]
		for i := 0; i < 80; i++ {
			var f, k uint32
			switch {
			case i < 20:
				f, k = (b&c)|(^b&d), 0x5A827999
			case i < 40:
				f, k = b^c^d, 0x6ED9EBA1
			case i < 60:
				f, k = (b&c)|(b&d)|(c&d), 0x8F1BBCDC
			default:
				f, k = b^c^d, 0xCA62C1D6
			}
			t := bits.RotateLeft32(a, 5) + f + e + k + w[i]
			a, b, c, d, e = t, a, bits.RotateLeft32(b, 30), c, d
		}
		h[0] += a
		h[1] += b
		h[2] += c
		h[3] += d
		h[4] += e
	}
	var out [20]byte
	for i, v := range h {
		binary.BigEndian.PutUint32(out[i*4:], v)
	}
	return out
}

func softEtherSecurePassword(username, password string, random []byte) [20]byte {
	upper := strings.Map(func(r rune) rune {
		if 'a' <= r && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, username)
	hashed := softEtherSHA0([]byte(password + upper))
	return softEtherSHA0(append(hashed[:], random...))
}

type seElement struct {
	name   string
	typ    uint32
	values []any
}

type sePack struct {
	elems []*seElement
}

func (p *sePack) find(name string) *seElement {
	for _, e := range p.elems {
		if strings.EqualFold(e.name, name) {
			return e
		}
	}
	return nil
}

func (p *sePack) set(name string, typ uint32, v any) {
	if e := p.find(name); e != nil {
		e.typ, e.values = typ, []any{v}
		return
	}
	p.elems = append(p.elems, &seElement{name: name, typ: typ, values: []any{v}})
}

func (p *sePack) addInt(name string, v uint32)  { p.set(name, seTypeInt, v) }
func (p *sePack) addData(name string, v []byte) { p.set(name, seTypeData, v) }
func (p *sePack) addStr(name string, v string)  { p.set(name, seTypeStr, v) }

func (p *sePack) getInt(name string) uint32 {
	e := p.find(name)
	if e == nil || e.typ != seTypeInt || len(e.values) == 0 {
		return 0
	}
	v, _ := e.values[0].(uint32)
	return v
}

func (p *sePack) getData(name string) []byte {
	e := p.find(name)
	if e == nil || e.typ != seTypeData || len(e.values) == 0 {
		return nil
	}
	v, _ := e.values[0].([]byte)
	return v
}

func (p *sePack) getStr(name string) string {
	e := p.find(name)
	if e == nil || e.typ != seTypeStr || len(e.values) == 0 {
		return ""
	}
	v, _ := e.values[0].(string)
	return v
}

func (p *sePack) marshal() []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(p.elems)))
	for _, e := range p.elems {
		b = binary.BigEndian.AppendUint32(b, uint32(len(e.name)+1))
		b = append(b, e.name...)
		b = binary.BigEndian.AppendUint32(b, e.typ)
		b = binary.BigEndian.AppendUint32(b, uint32(len(e.values)))
		for _, v := range e.values {
			switch e.typ {
			case seTypeInt:
				b = binary.BigEndian.AppendUint32(b, v.(uint32))
			case seTypeInt64:
				b = binary.BigEndian.AppendUint64(b, v.(uint64))
			case seTypeData:
				d := v.([]byte)
				b = binary.BigEndian.AppendUint32(b, uint32(len(d)))
				b = append(b, d...)
			case seTypeStr:
				s := v.(string)
				b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
				b = append(b, s...)
			case seTypeUniStr:
				s := v.(string)
				b = binary.BigEndian.AppendUint32(b, uint32(len(s)+1))
				b = append(b, s...)
				b = append(b, 0)
			}
		}
	}
	return b
}

func unmarshalSEPack(data []byte) (*sePack, error) {
	pos := 0
	u32 := func() (uint32, error) {
		if pos+4 > len(data) {
			return 0, fmt.Errorf("pack truncated")
		}
		v := binary.BigEndian.Uint32(data[pos : pos+4])
		pos += 4
		return v, nil
	}
	n, err := u32()
	if err != nil {
		return nil, err
	}
	if n > 4096 {
		return nil, fmt.Errorf("pack too many elements: %d", n)
	}
	p := &sePack{}
	for i := uint32(0); i < n; i++ {
		nameLen, err := u32()
		if err != nil || nameLen == 0 || pos+int(nameLen)-1 > len(data) {
			return nil, fmt.Errorf("pack invalid element name")
		}
		name := string(data[pos : pos+int(nameLen)-1])
		pos += int(nameLen) - 1

		typ, err := u32()
		if err != nil {
			return nil, err
		}
		num, err := u32()
		if err != nil || num == 0 || num > 4096 {
			return nil, fmt.Errorf("pack invalid value count")
		}
		e := &seElement{name: name, typ: typ, values: make([]any, 0, num)}
		for j := uint32(0); j < num; j++ {
			switch typ {
			case seTypeInt:
				v, err := u32()
				if err != nil {
					return nil, err
				}
				e.values = append(e.values, v)
			case seTypeInt64:
				if pos+8 > len(data) {
					return nil, fmt.Errorf("pack truncated int64")
				}
				v := binary.BigEndian.Uint64(data[pos : pos+8])
				pos += 8
				e.values = append(e.values, v)
			case seTypeData, seTypeStr, seTypeUniStr:
				sz, err := u32()
				if err != nil || sz > 16*1024*1024 || pos+int(sz) > len(data) {
					return nil, fmt.Errorf("pack invalid data len")
				}
				d := data[pos : pos+int(sz)]
				pos += int(sz)
				if typ == seTypeData {
					e.values = append(e.values, append([]byte(nil), d...))
				} else if typ == seTypeStr {
					e.values = append(e.values, string(d))
				} else {
					e.values = append(e.values, strings.TrimRight(string(d), "\x00"))
				}
			default:
				return nil, fmt.Errorf("pack unknown type %d", typ)
			}
		}
		p.elems = append(p.elems, e)
	}
	return p, nil
}

func writeSEHTTP(w io.Writer, path, host, contentType string, body []byte) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(http.TimeFormat))
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	b.WriteString("Keep-Alive: timeout=15; max=19\r\nConnection: Keep-Alive\r\n")
	fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	b.Write(body)
	_, err := w.Write(b.Bytes())
	return err
}

func readSEPackResponse(br *bufio.Reader) (*sePack, error) {
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http status %s", resp.Status)
	}
	n, err := strconv.Atoi(resp.Header.Get("Content-Length"))
	if err != nil || n <= 0 || n > 16*1024*1024 {
		return nil, fmt.Errorf("invalid content-length %q", resp.Header.Get("Content-Length"))
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(resp.Body, raw); err != nil {
		return nil, err
	}
	return unmarshalSEPack(raw)
}

func buildSELoginPack(uniqueID, random []byte, enableUDP bool, cliKeyV1 [20]byte, cliKeyV2 [128]byte, cliPort uint32, hubName string) []byte {
	if hubName == "" {
		hubName = "VPNGATE"
	}
	p := &sePack{}
	p.addStr("method", "login")
	p.addStr("hubname", hubName)
	p.addStr("username", "vpn")
	p.addInt("authtype", 1)
	sp := softEtherSecurePassword("vpn", "vpn", random)
	p.addData("secure_password", sp[:])
	p.addInt("use_encrypt", 1)
	p.addInt("use_compress", 0)
	if enableUDP {
		p.addInt("max_connection", 1)
		p.addInt("use_udp_acceleration", 1)
		p.addInt("udp_acceleration_max_version", 2)
		p.addInt("udp_acceleration_use_encryption", 1)
		p.addInt("udp_acceleration_client_ip", 0)
		p.addInt("udp_acceleration_client_port", cliPort)
		p.addData("udp_acceleration_client_key", cliKeyV1[:])
		p.addData("udp_acceleration_client_key_v2", cliKeyV2[:])
	} else {
		p.addInt("max_connection", 4)
		p.addInt("use_udp_acceleration", 0)
	}
	p.addInt("half_connection", 0)
	p.addInt("qos", 1)
	p.addInt("protocol", 0)

	const clientStr = "secon SoftEther Compatible Client"
	p.addStr("hello", clientStr)
	p.addInt("version", 502)
	p.addInt("build", 5187)
	p.addStr("client_str", clientStr)
	p.addInt("client_ver", 502)
	p.addInt("client_build", 5187)
	p.addInt("client_id", 0)
	p.addData("unique_id", uniqueID)
	return p.marshal()
}

func buildSEAdditionalConnectPack(sessionKey []byte) []byte {
	p := &sePack{}
	p.addStr("method", "additional_connect")
	p.addData("session_key", sessionKey)
	const clientStr = "secon SoftEther Compatible Client"
	p.addStr("client_str", clientStr)
	p.addInt("client_ver", 502)
	p.addInt("client_build", 5187)
	return p.marshal()
}

func computeIPv4Checksum(ip []byte) uint16 {
	var sum uint32
	for i := 0; i < len(ip); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func computeUDPChecksum(srcIP, dstIP, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2])) + uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2])) + uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += 17 + uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		return 0xFFFF
	}
	return cs
}

func buildDHCPFrame(msgType byte, xid uint32, myMAC [6]byte, reqIP, serverIP []byte) []byte {
	bootp := make([]byte, 300)
	bootp[0], bootp[1], bootp[2] = 1, 1, 6
	binary.BigEndian.PutUint32(bootp[4:8], xid)
	binary.BigEndian.PutUint16(bootp[10:12], 0x8000)
	copy(bootp[28:34], myMAC[:])
	bootp[236], bootp[237], bootp[238], bootp[239] = 99, 130, 83, 99
	idx := 240
	bootp[idx], bootp[idx+1], bootp[idx+2] = 53, 1, msgType
	idx += 3
	if len(reqIP) == 4 {
		bootp[idx], bootp[idx+1] = 50, 4
		copy(bootp[idx+2:idx+6], reqIP)
		idx += 6
	}
	if len(serverIP) == 4 {
		bootp[idx], bootp[idx+1] = 54, 4
		copy(bootp[idx+2:idx+6], serverIP)
		idx += 6
	}
	bootp[idx], bootp[idx+1], bootp[idx+2], bootp[idx+3], bootp[idx+4] = 55, 3, 1, 3, 6
	bootp[idx+5] = 255
	bootp = bootp[:idx+6]

	udpLen := 8 + len(bootp)
	ipLen := 20 + udpLen
	eth := make([]byte, 14+ipLen)
	for i := 0; i < 6; i++ {
		eth[i] = 0xff
	}
	copy(eth[6:12], myMAC[:])
	eth[12], eth[13] = 0x08, 0x00

	ip := eth[14 : 14+20]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8], ip[9] = 64, 17
	ip[16], ip[17], ip[18], ip[19] = 255, 255, 255, 255
	binary.BigEndian.PutUint16(ip[10:12], computeIPv4Checksum(ip))

	udpSeg := eth[34:]
	binary.BigEndian.PutUint16(udpSeg[0:2], 68)
	binary.BigEndian.PutUint16(udpSeg[2:4], 67)
	binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpLen))
	copy(udpSeg[8:], bootp)
	binary.BigEndian.PutUint16(udpSeg[6:8], computeUDPChecksum(ip[12:16], ip[16:20], udpSeg))
	return eth
}

func buildARPFrame(op uint16, srcMAC [6]byte, srcIP [4]byte, dstMAC [6]byte, dstIP [4]byte) []byte {
	var f [42]byte
	if op == 1 {
		copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	} else {
		copy(f[0:6], dstMAC[:])
	}
	copy(f[6:12], srcMAC[:])
	f[12], f[13] = 0x08, 0x06
	binary.BigEndian.PutUint16(f[14:16], 1)
	binary.BigEndian.PutUint16(f[16:18], 0x0800)
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:22], op)
	copy(f[22:28], srcMAC[:])
	copy(f[28:32], srcIP[:])
	copy(f[32:38], dstMAC[:])
	copy(f[38:42], dstIP[:])
	return f[:]
}

func parseSENatTPort(ka []byte) uint16 {
	const sig = "NATT_MY_PORT"
	idx := bytes.Index(ka, []byte(sig))
	if idx < 0 {
		return 0
	}
	tail := ka[idx+len(sig):]
	if len(tail) < 2 {
		return 0
	}
	// 4 字节大端 uint32 (0x00, 0x00, hi, lo)
	if len(tail) >= 4 && tail[0] == 0 && tail[1] == 0 {
		if p := binary.BigEndian.Uint16(tail[2:4]); p > 0 {
			return p
		}
	}
	// ASCII 十进制格式 (如 "NATT_MY_PORT40003" 或 "NATT_MY_PORT=40003")
	hasSep := tail[0] == '=' || tail[0] == ':' || tail[0] == ' '
	start := 0
	if hasSep {
		start = 1
	}
	end := start
	for end < len(tail) && end-start < 5 && tail[end] >= '0' && tail[end] <= '9' {
		end++
	}
	digits := end - start
	if digits >= 1 {
		terminated := end == len(tail) || tail[end] == 0 || tail[end] == ',' || tail[end] == ';' || tail[end] == ' ' || tail[end] == '\r' || tail[end] == '\n'
		if hasSep || digits >= 4 || (digits >= 3 && terminated) {
			if v, err := strconv.Atoi(string(tail[start:end])); err == nil && v > 0 && v <= 65535 {
				return uint16(v)
			}
		}
	}
	// 2 字节大端 uint16
	if p := binary.BigEndian.Uint16(tail[0:2]); p > 0 {
		return p
	}
	return 0
}

func (sess *sstpSession) startSEUDPReadLoop(u *seUDPAccel, udpConn net.Conn) {
	go func() {
		defer func() {
			_ = udpConn.Close()
			if u.getConn() == udpConn {
				u.close()
				if sess.seUDPOnly && sess.markDead != nil {
					sess.markDead()
				}
			}
		}()
		rxBuf := make([]byte, 4096)
		consecErr := 0
		for {
			n, rErr := udpConn.Read(rxBuf)
			if rErr != nil {
				if u.closed.Load() || !isAlive(sess) || u.getConn() != udpConn || stderrors.Is(rErr, stdnet.ErrClosed) || stderrors.Is(rErr, io.EOF) {
					return
				}
				consecErr++
				if consecErr > 15 {
					return
				}
				time.Sleep(80 * time.Millisecond)
				continue
			}
			consecErr = 0
			_, compFlag, eth, ok := u.decryptPacket(rxBuf[:n])
			if !ok {
				continue
			}
			now := time.Now().UnixNano()
			u.lastRxNano.Store(now)
			sess.seLastRxNano.Store(now)
			u.ready.Store(true)
			u.readyOnce.Do(func() {
				go func() {
					_ = u.sendFrame(nil)
				}()
				close(u.readyCh)
				errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] 原生 UDP 加速已激活 (%s) | 版本: V%d | 明文:%v | Fast:%v | UDP端口: %d", sess.seSlotKey, u.version, u.plainText, u.fastDetect, u.getServerPort()))
			})
			if len(eth) > 0 && compFlag == 0 && sess.seFrameHandler != nil {
				sess.seFrameHandler(eth)
			}
		}
	}()
}

func (sess *sstpSession) trySwitchSEUDPPort(newPort uint16) {
	u := sess.seUDP
	if u == nil || newPort == 0 || u.closed.Load() || !isAlive(sess) {
		return
	}
	if u.ready.Load() && time.Now().UnixNano()-u.lastRxNano.Load() < int64(3*time.Second) {
		return
	}
	u.writeMu.Lock()
	if u.closed.Load() || u.serverPort == newPort || u.dialer == nil || u.connCtx == nil {
		u.writeMu.Unlock()
		return
	}
	if u.triedPorts == nil {
		u.triedPorts = make(map[uint16]bool)
	}
	if u.triedPorts[newPort] {
		u.writeMu.Unlock()
		return
	}
	u.triedPorts[newPort] = true
	oldPort := u.serverPort
	ctx := u.connCtx
	dest := u.serverDest
	dialer := u.dialer
	u.writeMu.Unlock()

	go func() {
		udpDest := net.UDPDestination(dest.Address, net.Port(newPort))
		newConn, err := dialer.Dial(ctx, udpDest)
		if err != nil {
			errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] NAT-T 切换 UDP 端口 %d->%d 拨号失败: %v", oldPort, newPort, err))
			return
		}
		trySetUDPBuffers(newConn, 8*1024*1024)

		u.writeMu.Lock()
		if u.closed.Load() || !isAlive(sess) || (u.ready.Load() && time.Now().UnixNano()-u.lastRxNano.Load() < int64(3*time.Second)) {
			u.writeMu.Unlock()
			_ = newConn.Close()
			return
		}
		oldConn := u.conn
		u.conn = newConn
		u.serverPort = newPort
		u.writeMu.Unlock()

		errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] 收到 NAT-T 端口通告，切换 UDP 端口: %d -> %d (%s)", oldPort, newPort, sess.seSlotKey))
		sess.startSEUDPReadLoop(u, newConn)
		if oldConn != nil {
			_ = oldConn.Close()
		}
		_ = u.sendFrame(nil)
	}()
}

func (sess *sstpSession) startSEUDPAccel(connCtx context.Context, serverDest net.Destination, dialer internet.Dialer, u *seUDPAccel) error {
	udpDest := net.UDPDestination(serverDest.Address, net.Port(u.serverPort))
	udpConn, err := dialer.Dial(connCtx, udpDest)
	if err != nil {
		u.close()
		return fmt.Errorf("UDP 拨号 %s 失败: %w", udpDest.String(), err)
	}
	trySetUDPBuffers(udpConn, 8*1024*1024)

	u.writeMu.Lock()
	u.conn = udpConn
	u.connCtx = connCtx
	u.serverDest = serverDest
	u.dialer = dialer
	u.triedPorts = map[uint16]bool{u.serverPort: true}
	u.writeMu.Unlock()

	sess.startSEUDPReadLoop(u, udpConn)

	go func() {
		for i := 0; i < 55; i++ {
			if u.closed.Load() || !isAlive(sess) {
				return
			}
			if u.ready.Load() {
				break
			}
			_ = u.sendFrame(nil)
			time.Sleep(150 * time.Millisecond)
		}

		kaInterval := 600 * time.Millisecond
		kaTimeout := 20 * time.Second
		if u.fastDetect {
			kaInterval = 500 * time.Millisecond
			kaTimeout = 18 * time.Second
		}

		ticker := time.NewTicker(kaInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				if u.closed.Load() {
					return
				}
				if u.ready.Load() && time.Now().UnixNano()-u.lastRxNano.Load() > int64(kaTimeout) {
					if !sess.seRetiring.Load() {
						errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] UDP 连续 %v 无响应，断开会话 (%s)", kaTimeout, sess.seSlotKey))
					}
					u.close()
					if sess.seUDPOnly && sess.markDead != nil {
						sess.markDead()
					}
					return
				}
				if err := u.sendFrame(nil); err != nil {
					u.close()
					if sess.seUDPOnly && sess.markDead != nil {
						sess.markDead()
					}
					return
				}
			}
		}
	}()
	return nil
}

func (sess *sstpSession) runSEReceiveLoop(pipe *sePipe) {
	defer sess.removeSEPipe(pipe)

	var hdr [4]byte
	rxBuf := make([]byte, 65536)
	br := pipe.br

	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		now := time.Now().UnixNano()
		sess.seLastRxNano.Store(now)
		pipe.lastRxNano.Store(now)
		numPkts := binary.BigEndian.Uint32(hdr[:])

		if numPkts == 0xFFFFFFFF {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			kaLen := binary.BigEndian.Uint32(hdr[:])
			if kaLen > 65536 {
				return
			}
			if kaLen > 0 {
				if sess.seUDP != nil && kaLen <= 4096 {
					kaBuf := rxBuf[:kaLen]
					if _, err := io.ReadFull(br, kaBuf); err != nil {
						return
					}
					if natPort := parseSENatTPort(kaBuf); natPort > 0 {
						sess.trySwitchSEUDPPort(natPort)
					}
				} else {
					if _, err := io.CopyN(io.Discard, br, int64(kaLen)); err != nil {
						return
					}
				}
			}
			continue
		}
		if numPkts == 0 {
			continue
		}
		if numPkts > 1024 {
			return
		}

		for i := uint32(0); i < numPkts; i++ {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			pktLen := binary.BigEndian.Uint32(hdr[:])
			if pktLen == 0 || pktLen > 65536 {
				return
			}
			eth := rxBuf[:pktLen]
			if _, err := io.ReadFull(br, eth); err != nil {
				return
			}
			if sess.seFrameHandler != nil {
				sess.seFrameHandler(eth)
			}
		}
	}
}

func (sess *sstpSession) runSEKeepaliveLoop(pipe *sePipe) {
	defer sess.removeSEPipe(pipe)

	var kaFrame [8 + 32]byte
	binary.BigEndian.PutUint32(kaFrame[0:4], 0xFFFFFFFF)
	binary.BigEndian.PutUint32(kaFrame[4:8], 32)
	_, _ = rand.Read(kaFrame[8:])

	kaTimeout := sess.seKATimeout
	if kaTimeout <= 0 {
		kaTimeout = 30 * time.Second
	}
	kaInterval := kaTimeout / 4
	if kaInterval < 3*time.Second {
		kaInterval = 3 * time.Second
	} else if kaInterval > 10*time.Second {
		kaInterval = 10 * time.Second
	}

	ticker := time.NewTicker(kaInterval)
	defer ticker.Stop()
	for {
		select {
		case <-sess.dead:
			return
		case <-ticker.C:
			if pipe.closed.Load() {
				return
			}
			if (sess.seUDP == nil || !sess.seUDP.isReady()) && time.Now().UnixNano()-pipe.lastRxNano.Load() > int64(kaTimeout+10*time.Second) {
				return
			}
			if err := pipe.writeFrame(kaFrame[:]); err != nil {
				return
			}
		}
	}
}

func (sess *sstpSession) ensureSEElasticManager(serverDest net.Destination, dialer internet.Dialer) {
	if !sess.isSoftEther || len(sess.seSessionKey) != 20 || sess.seMaxConns <= 1 || sess.seUDP != nil || sess.seUDPOnly {
		return
	}
	sess.seMgrOnce.Do(func() {
		go func() {
			target := sess.seMaxConns
			consecFails := 0

			tryFillToTarget := func() {
				need := target - sess.activeSEPipeCount()
				if need <= 0 || !isAlive(sess) || consecFails >= 3 {
					return
				}
				var wg sync.WaitGroup
				var okCnt atomic.Int32
				for i := 0; i < need; i++ {
					wg.Add(1)
					go func(idx int) {
						defer wg.Done()
						if idx > 0 {
							select {
							case <-time.After(time.Duration(idx) * 120 * time.Millisecond):
							case <-sess.dead:
								return
							}
						}
						if !isAlive(sess) || sess.activeSEPipeCount() >= target {
							return
						}
						if sess.dialSoftEtherAdditionalPipe(serverDest, dialer) {
							okCnt.Add(1)
						}
					}(i)
				}
				wg.Wait()
				if okCnt.Load() > 0 {
					consecFails = 0
				} else {
					consecFails++
				}
			}

			tryFillToTarget()

			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-sess.dead:
					return
				case <-sess.seHealCh:
					select {
					case <-time.After(300 * time.Millisecond):
					case <-sess.dead:
						return
					}
					consecFails = 0
					tryFillToTarget()
				case <-ticker.C:
					if sess.activeSEPipeCount() < target {
						if consecFails > 0 {
							consecFails--
						}
						tryFillToTarget()
					}
				}
			}
		}()
	})
}

func (sess *sstpSession) dialSoftEtherAdditionalPipe(serverDest net.Destination, dialer internet.Dialer) bool {
	if !isAlive(sess) {
		return false
	}
	pipeCtx, pipeCancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-sess.dead:
			pipeCancel()
		case <-pipeCtx.Done():
		}
	}()

	dest := net.TCPDestination(serverDest.Address, sess.seActivePort)
	rawConn, tlsConn, err := dialTLSWatchdog(pipeCtx, dialer, dest, sess.seSNIHost, 6500*time.Millisecond)
	if err != nil {
		pipeCancel()
		return false
	}

	br := bufio.NewReaderSize(tlsConn, 262144)

	var helloPack *sePack
	err = RunWithWatchdog(rawConn, 5500*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/connect.cgi", sess.seHost, "image/jpeg", []byte("VPNCONNECT")); wErr != nil {
			return wErr
		}
		var rErr error
		helloPack, rErr = readSEPackResponse(br)
		return rErr
	})
	if err != nil || helloPack.getInt("error") != 0 {
		_ = rawConn.Close()
		pipeCancel()
		return false
	}

	addBytes := buildSEAdditionalConnectPack(sess.seSessionKey)
	var addPack *sePack
	err = RunWithWatchdog(rawConn, 6500*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/vpn.cgi", sess.seHost, "application/octet-stream", addBytes); wErr != nil {
			return wErr
		}
		for i := 0; i < 20; i++ {
			ap, rErr := readSEPackResponse(br)
			if rErr != nil {
				return rErr
			}
			if ap.getInt("noop") != 2 {
				addPack = ap
				return nil
			}
		}
		return fmt.Errorf("too many noop")
	})
	if err != nil || addPack == nil || addPack.getInt("error") != 0 {
		_ = rawConn.Close()
		pipeCancel()
		return false
	}

	dir := addPack.getInt("direction")
	pipe := &sePipe{
		rawConn:   rawConn,
		tlsConn:   tlsConn,
		br:        br,
		bw:        bufio.NewWriterSize(tlsConn, 262144),
		direction: dir,
	}
	pipe.lastRxNano.Store(time.Now().UnixNano())

	if !isAlive(sess) {
		pipe.close()
		pipeCancel()
		return false
	}

	totalPipes := sess.addSEPipe(pipe)
	if pipe.closed.Load() {
		pipeCancel()
		return false
	}

	errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL] 弹性管道已挂载 (%s) | 活跃管道: %d/%d | dir=%d", sess.seSlotKey, totalPipes, sess.seMaxConns, dir))

	go func() {
		sess.runSEReceiveLoop(pipe)
		pipeCancel()
	}()
	go sess.runSEKeepaliveLoop(pipe)
	return true
}

func (sess *sstpSession) startSERoamPrewarmWatcher(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string) {
	if !sess.isSoftEther {
		return
	}
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				if sess.seRetiring.Load() || !isAlive(sess) {
					return
				}
				curGen := errors.WGRoamGen.Load()
				if curGen == sess.seRoamGen {
					continue
				}
				// 主隧道已失活时让常规重连接管，禁止 HotSwap 并发抢通道
				if sess.seUDPOnly && (sess.seUDP == nil || !sess.seUDP.isReady()) {
					sess.seRoamGen = curGen
					continue
				}
				// 等待 1.5s 让外层 WireGuard 在新端口完成 Rekey 握手与 0 延迟确认
				select {
				case <-time.After(1500 * time.Millisecond):
				case <-sess.dead:
					return
				}
				if sess.seRetiring.Load() || !isAlive(sess) {
					return
				}
				var newSess *sstpSession
				var err error
				for attempt := 0; attempt < 1; attempt++ {
					if sess.seRetiring.Load() || !isAlive(sess) {
						return
					}
					newSess, _, err = dialSoftEtherNativeSessionEx(serverDest, dialer, baseKey, slotKey, sess.seActivePort, sess.seUDPOnly, false)
					if err == nil && newSess != nil {
						break
					}
					errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-HotSwap] 漫游后新隧道预热失败 (第%d次): %v", attempt+1, err))
				}
				if err != nil || newSess == nil {
					sess.seRoamGen = errors.WGRoamGen.Load()
					continue
				}
				sessMu.Lock()
				cur := sessPool[slotKey]
				if cur == sess || cur == nil || !isAlive(cur) {
					sessPool[slotKey] = newSess
					fastSessMap.Store(slotKey, newSess)
					sessMu.Unlock()
				} else {
					sessMu.Unlock()
					newSess.markDead()
					return
				}
				sess.seRetiring.Store(true)
				errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-HotSwap] 检测到外层漫游，新隧道已预热并无缝接管 (%s) | 旧隧道 18s 后静默回收", slotKey))
				// 旧隧道继续承载在途流量 18s（抢在 +35s 服务端看门狗之前主动平滑回收）
				time.AfterFunc(18*time.Second, func() {
					if sess.markDead != nil {
						sess.markDead()
					}
				})
				return
			}
		}
	}()
}

func dialSoftEtherNativeSession(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, knownPort net.Port, enableUDP bool) (*sstpSession, net.Port, error) {
	return dialSoftEtherNativeSessionEx(serverDest, dialer, baseKey, slotKey, knownPort, enableUDP, true)
}

func dialSoftEtherNativeSessionEx(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, knownPort net.Port, enableUDP bool, autoBind bool) (*sstpSession, net.Port, error) {
	sess, port, err := dialSoftEtherNativeSessionWithHub(serverDest, dialer, baseKey, slotKey, knownPort, enableUDP, "VPNGATE", autoBind)
	if err != nil && strings.Contains(err.Error(), "阶段[1-TLS]") && strings.Contains(err.Error(), "deadline exceeded") {
		errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL] %s 首次 TLS 超时（可能受前置握手延迟影响），立即补拨重试 1 次", serverDest.String()))
		sess, port, err = dialSoftEtherNativeSessionWithHub(serverDest, dialer, baseKey, slotKey, knownPort, enableUDP, "VPNGATE", autoBind)
	}
	if err != nil && strings.Contains(err.Error(), "server error 8") {
		errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL] %s 未找到 Hub VPNGATE，自动改用默认 Hub VPN 重试", serverDest.String()))
		return dialSoftEtherNativeSessionWithHub(serverDest, dialer, baseKey, slotKey, port, enableUDP, "VPN", autoBind)
	}
	return sess, port, err
}

func dialSoftEtherNativeSessionWithHub(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, knownPort net.Port, enableUDP bool, hubName string, autoBind bool) (*sstpSession, net.Port, error) {
	bgCtx := context.Background()
	roamGen := errors.WGRoamGen.Load()
	connCtx, connCancel := context.WithCancel(bgCtx)
	var handshakeSucceeded atomic.Bool
	defer func() {
		if !handshakeSucceeded.Load() {
			connCancel()
		}
	}()

	host := serverDest.Address.String()
	sniHost := host
	if serverDest.Address.Family().IsIP() {
		sniHost = ""
	}

	var rawConn net.Conn
	var tlsConn *tls.Conn
	var activePort net.Port
	var err error

	if knownPort != 0 {
		activePort = knownPort
		rawConn, tlsConn, err = dialTLSWatchdog(connCtx, dialer, net.TCPDestination(serverDest.Address, knownPort), sniHost, 6500*time.Millisecond)
	} else {
		rawConn, tlsConn, activePort, err = dialTLSSerialCandidate(connCtx, dialer, serverDest, sniHost)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("阶段[1-TLS]: %w", err)
	}

	br := bufio.NewReaderSize(tlsConn, 262144)

	var helloPack *sePack
	err = RunWithWatchdog(rawConn, 6000*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/connect.cgi", host, "image/jpeg", []byte("VPNCONNECT")); wErr != nil {
			return wErr
		}
		var rErr error
		helloPack, rErr = readSEPackResponse(br)
		return rErr
	})
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[2-connect.cgi]: %w", err)
	}
	if code := helloPack.getInt("error"); code != 0 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[2-hello]: %w", formatSEError(code))
	}
	randomBytes := helloPack.getData("random")
	if helloPack.getStr("hello") == "" || len(randomBytes) != 20 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[2-hello]: 非 SoftEther 服务端 (randomLen=%d)", len(randomBytes))
	}

	uniqueID := make([]byte, 20)
	_, _ = rand.Read(uniqueID)
	var cliKeyV1 [20]byte
	var cliKeyV2 [128]byte
	var portRand [4]byte
	_, _ = rand.Read(cliKeyV1[:])
	_, _ = rand.Read(cliKeyV2[:])
	_, _ = rand.Read(portRand[:])
	cliPort := 10000 + (binary.BigEndian.Uint32(portRand[:]) % 50000)

	loginBytes := buildSELoginPack(uniqueID, randomBytes, enableUDP, cliKeyV1, cliKeyV2, cliPort, hubName)

	var welcomePack *sePack
	err = RunWithWatchdog(rawConn, 7500*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/vpn.cgi", host, "application/octet-stream", loginBytes); wErr != nil {
			return wErr
		}
		for i := 0; i < 30; i++ {
			wp, rErr := readSEPackResponse(br)
			if rErr != nil {
				return rErr
			}
			if wp.getInt("noop") != 2 {
				welcomePack = wp
				return nil
			}
		}
		return fmt.Errorf("too many noop packets")
	})
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[3-vpn.cgi]: %w", err)
	}
	if code := welcomePack.getInt("error"); code != 0 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[3-auth]: %w", formatSEError(code))
	}
	if welcomePack.getInt("Redirect") != 0 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[3-auth]: cluster redirect 不支持")
	}

	kaTimeout := time.Duration(welcomePack.getInt("timeout")) * time.Millisecond
	if kaTimeout <= 0 {
		kaTimeout = 30 * time.Second
	}

	sessionKey := append([]byte(nil), welcomePack.getData("session_key")...)
	maxConns := int(welcomePack.getInt("max_connection"))
	if maxConns < 1 {
		maxConns = 1
	} else if maxConns > 4 {
		maxConns = 4
	}

	var udpAccel *seUDPAccel
	if enableUDP {
		if welcomePack.getInt("use_udp_acceleration") == 0 {
			_ = rawConn.Close()
			return nil, activePort, fmt.Errorf("服务端未开启 UDP 加速 (flag=0, port=%d, ver=%d)",
				welcomePack.getInt("udp_acceleration_server_port"),
				welcomePack.getInt("udp_acceleration_version"))
		}
		srvPort := welcomePack.getInt("udp_acceleration_server_port")
		srvCookie := welcomePack.getInt("udp_acceleration_server_cookie")
		srvCliCookie := welcomePack.getInt("udp_acceleration_client_cookie")
		ver := welcomePack.getInt("udp_acceleration_version")
		if ver == 0 {
			ver = 1
		}
		plainText := welcomePack.find("udp_acceleration_use_encryption") != nil &&
			welcomePack.getInt("udp_acceleration_use_encryption") == 0
		fastDetect := welcomePack.getInt("udp_acceleration_fast_disconnect_detect") != 0

		if srvPort == 0 || srvPort > 65535 || srvCookie == 0 || srvCliCookie == 0 {
			_ = rawConn.Close()
			return nil, activePort, fmt.Errorf("UDP 加速参数无效 (port=%d, ver=%d, srvCookie=%d, cliCookie=%d)",
				srvPort, ver, srvCookie, srvCliCookie)
		}
		u := &seUDPAccel{
			version:      ver,
			plainText:    plainText,
			fastDetect:   fastDetect,
			serverPort:   uint16(srvPort),
			serverCookie: srvCookie,
			clientCookie: srvCliCookie,
			clientKeyV1:  cliKeyV1,
			startNano:    time.Now().UnixNano(),
			readyCh:      make(chan struct{}),
		}
		_, _ = rand.Read(u.noncePrefix[:])

		srvKeyV2 := welcomePack.getData("udp_acceleration_server_key_v2")
		srvKeyV1 := welcomePack.getData("udp_acceleration_server_key")
		okKey := false
		if plainText {
			okKey = true
		} else if ver >= 2 && len(srvKeyV2) >= 32 {
			aSend, e1 := chacha20poly1305.New(cliKeyV2[:32])
			aRecv, e2 := chacha20poly1305.New(srvKeyV2[:32])
			if e1 == nil && e2 == nil {
				u.version = 2
				u.aeadSend = aSend
				u.aeadRecv = aRecv
				okKey = true
			}
		} else if len(srvKeyV1) == 20 {
			u.version = 1
			copy(u.serverKeyV1[:], srvKeyV1)
			okKey = true
		}
		if !okKey {
			_ = rawConn.Close()
			return nil, activePort, fmt.Errorf("UDP 加速密钥无效 (ver=%d, v2Len=%d, v1Len=%d)", ver, len(srvKeyV2), len(srvKeyV1))
		}
		udpAccel = u
		maxConns = 1
	}

	mtu, mss := uint32(1360), uint16(1320)
	if udpAccel != nil {
		mtu, mss = 1160, 1120
	}
	s, ep, err := newGVisorStack(mtu)
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, err
	}

	var myMAC [6]byte
	_, _ = rand.Read(myMAC[:])
	myMAC[0] = (myMAC[0] & 0xfe) | 0x02
	var defaultGW [6]byte
	for i := 0; i < 6; i++ {
		defaultGW[i] = 0xff
	}

	nowNano := time.Now().UnixNano()
	initPipe := &sePipe{
		rawConn:   rawConn,
		tlsConn:   tlsConn,
		br:        br,
		bw:        bufio.NewWriterSize(tlsConn, 262144),
		direction: 0,
	}
	initPipe.lastRxNano.Store(nowNano)

	sess := &sstpSession{
		s:            s,
		rawConn:      rawConn,
		tlsConn:      tlsConn,
		bw:           initPipe.bw,
		dead:         make(chan struct{}),
		isSoftEther:  true,
		myMAC:        myMAC,
		seSlotKey:    slotKey,
		seHost:       host,
		seSNIHost:    sniHost,
		seActivePort: activePort,
		seSessionKey: sessionKey,
		seMaxConns:   maxConns,
		seKATimeout:  kaTimeout,
		seHealCh:     make(chan struct{}, 4),
		sePipes:      []*sePipe{initPipe},
		seUDP:        udpAccel,
		seUDPOnly:    enableUDP,
		seRoamGen:    roamGen,
	}
	sess.gwMAC.Store(defaultGW)

	sess.seLastRxNano.Store(nowNano)
	sess.seLastActiveNano.Store(nowNano)

	type dhcpLease struct {
		ip        tcpip.Address
		prefixLen int
	}
	ipReady := make(chan dhcpLease, 1)
	var once sync.Once
	var deadOnce sync.Once
	var assignedIP, gatewayIP [4]byte
	var hasIP, offerReceived, gwARPResolved atomic.Bool

	markDead := func() {
		deadOnce.Do(func() {
			close(sess.dead)
			unbindSlotSession(baseKey, slotKey, sess)
			if sess.seUDP != nil {
				sess.seUDP.close()
			}
			sess.closeAllSEPipes()
			connCancel()
			s.Close()
			go sess.closeDoT()
		})
	}
	sess.markDead = markDead

	xidBytes := make([]byte, 4)
	_, _ = rand.Read(xidBytes)
	dhcpXid := binary.BigEndian.Uint32(xidBytes)

	sess.seFrameHandler = func(eth []byte) {
		if len(eth) < 14 {
			return
		}
		etherType := binary.BigEndian.Uint16(eth[12:14])
		if etherType == 0x0806 && len(eth) >= 42 {
			arpOp := binary.BigEndian.Uint16(eth[20:22])
			if arpOp == 1 && hasIP.Load() && bytes.Equal(eth[38:42], assignedIP[:]) {
				var dstMAC [6]byte
				var dstIP [4]byte
				copy(dstMAC[:], eth[22:28])
				copy(dstIP[:], eth[28:32])
				_ = sess.writeSoftEtherFrames([][]byte{buildARPFrame(2, myMAC, assignedIP, dstMAC, dstIP)})
			} else if arpOp == 2 && hasIP.Load() && bytes.Equal(eth[28:32], gatewayIP[:]) {
				var realGW [6]byte
				copy(realGW[:], eth[22:28])
				sess.gwMAC.Store(realGW)
				gwARPResolved.Store(true)
			}
			return
		}
		if etherType != 0x0800 {
			return
		}
		ipPkt := eth[14:]
		if len(ipPkt) < 20 {
			return
		}
		if tot := int(binary.BigEndian.Uint16(ipPkt[2:4])); tot >= 20 && tot <= len(ipPkt) {
			ipPkt = ipPkt[:tot]
		}
		if ipPkt[9] == 17 {
			ihl := int(ipPkt[0]&0x0f) * 4
			if len(ipPkt) >= ihl+8+240 {
				srcPort := binary.BigEndian.Uint16(ipPkt[ihl : ihl+2])
				dstPort := binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4])
				if srcPort == 67 && dstPort == 68 {
					bootp := ipPkt[ihl+8:]
					if binary.BigEndian.Uint32(bootp[4:8]) == dhcpXid && len(bootp) > 240 {
						yiaddr := bootp[16:20]
						var msgType byte
						var srvID, subnetMask, routerOpt, dnsOpt []byte
						opts := bootp[240:]
						for k := 0; k < len(opts); {
							code := opts[k]
							if code == 255 {
								break
							}
							if code == 0 {
								k++
								continue
							}
							if k+1 >= len(opts) {
								break
							}
							olen := int(opts[k+1])
							if k+2+olen > len(opts) {
								break
							}
							if code == 1 && olen == 4 {
								subnetMask = opts[k+2 : k+6]
							} else if code == 3 && olen >= 4 {
								routerOpt = opts[k+2 : k+6]
							} else if code == 6 && olen >= 4 {
								dnsOpt = opts[k+2 : k+6]
							} else if code == 53 && olen >= 1 {
								msgType = opts[k+2]
							} else if code == 54 && olen == 4 {
								srvID = opts[k+2 : k+6]
							}
							k += 2 + olen
						}
						if !gwARPResolved.Load() {
							var srcMAC [6]byte
							copy(srcMAC[:], eth[6:12])
							sess.gwMAC.Store(srcMAC)
						}
						if msgType == 2 {
							offerReceived.Store(true)
							_ = sess.writeSoftEtherFrames([][]byte{buildDHCPFrame(3, dhcpXid, myMAC, yiaddr, srvID)})
						} else if msgType == 5 {
							if hasIP.Load() {
								return
							}
							once.Do(func() {
								copy(assignedIP[:], yiaddr)
								if len(routerOpt) == 4 {
									copy(gatewayIP[:], routerOpt)
								}
								if len(dnsOpt) == 4 {
									copy(sess.dhcpDNS[:], dnsOpt)
									sess.hasDHCPDNS.Store(true)
								}
								hasIP.Store(true)
								if gatewayIP != ([4]byte{}) {
									_ = sess.writeSoftEtherFrames([][]byte{buildARPFrame(1, myMAC, assignedIP, [6]byte{}, gatewayIP)})
								}
								addr := tcpip.AddrFromSlice(yiaddr)
								prefixLen := 16
								if len(subnetMask) == 4 {
									mask := binary.BigEndian.Uint32(subnetMask)
									if mask != 0 && (^mask&(^mask+1)) == 0 {
										prefixLen = bits.OnesCount32(mask)
									}
								}
								modeTag := fmt.Sprintf("SoftEther-SSL (QoS=1, maxConn=%d)", maxConns)
								if udpAccel != nil {
									modeTag = fmt.Sprintf("SoftEther-SSL+UDP加速V%d (UDP:%d)", udpAccel.version, udpAccel.getServerPort())
								}
								errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate] 隧道就绪 (%s) | 协议: %s | 端口: %d | IP: %s/%d", slotKey, modeTag, activePort, addr.String(), prefixLen))
								ipReady <- dhcpLease{ip: addr, prefixLen: prefixLen}
							})
						}
					}
					return
				}
			}
		}

		sess.seLastActiveNano.Store(time.Now().UnixNano())
		clampIPv4TCPMSSInPlace(ipPkt, mss)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(ipPkt),
		})
		ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
	}

	go sess.runSEReceiveLoop(initPipe)
	go sess.runSEKeepaliveLoop(initPipe)

	if enableUDP {
		if err := sess.startSEUDPAccel(connCtx, serverDest, dialer, udpAccel); err != nil {
			markDead()
			return nil, activePort, fmt.Errorf("阶段[3.5-UDP]: %w", err)
		}
		select {
		case <-udpAccel.readyCh:
		case <-sess.dead:
			markDead()
			return nil, activePort, fmt.Errorf("阶段[3.5-UDP]: 等待 UDP 握手时会话断开")
		case <-time.After(8000 * time.Millisecond):
			markDead()
			return nil, activePort, fmt.Errorf("阶段[3.5-UDP]: UDP 加速通道 8.0s 未收到服务端回包，拒绝回落 TCP")
		}
	}

	discoverFrame := buildDHCPFrame(1, dhcpXid, myMAC, nil, nil)
	_ = sess.writeSoftEtherFrames([][]byte{discoverFrame})

	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for i := 0; i < 20; i++ {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				if hasIP.Load() || offerReceived.Load() {
					return
				}
				_ = sess.writeSoftEtherFrames([][]byte{discoverFrame})
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				now := time.Now().UnixNano()
				if now-sess.seLastRxNano.Load() > int64(kaTimeout+15*time.Second) ||
					now-sess.seLastActiveNano.Load() > int64(600*time.Second) {
					markDead()
					return
				}
			}
		}
	}()

	go func() {
		defer markDead()
		var batch [128]*stack.PacketBuffer
		var pipesBuf [4]*sePipe
		var buckets [4][]*stack.PacketBuffer
		for i := range buckets {
			buckets[i] = make([]*stack.PacketBuffer, 0, 64)
		}
		var countBuf [4]byte
		var frameHdr [18]byte
		copy(frameHdr[10:16], myMAC[:])
		frameHdr[16], frameHdr[17] = 0x08, 0x00

		var udpEthBuf [2048]byte
		copy(udpEthBuf[6:12], myMAC[:])
		udpEthBuf[12], udpEthBuf[13] = 0x08, 0x00

		flushBucket := func(pipe *sePipe, pkts []*stack.PacketBuffer) {
			if len(pkts) == 0 {
				return
			}
			gw := sess.gwMAC.Load().([6]byte)
			copy(frameHdr[4:10], gw[:])
			binary.BigEndian.PutUint32(countBuf[:], uint32(len(pkts)))

			pipe.writeMu.Lock()
			if pipe.tlsConn != nil {
				_ = pipe.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
			}
			_, wErr := pipe.bw.Write(countBuf[:])
			for i, p := range pkts {
				pkts[i] = nil
				v := p.ToView()
				ipData := v.AsSlice()
				clampIPv4TCPMSSInPlace(ipData, mss)
				binary.BigEndian.PutUint32(frameHdr[0:4], uint32(14+len(ipData)))
				if wErr == nil {
					_, wErr = pipe.bw.Write(frameHdr[:])
				}
				if wErr == nil {
					_, wErr = pipe.bw.Write(ipData)
				}
				v.Release()
				p.DecRef()
			}
			if wErr == nil {
				wErr = pipe.bw.Flush()
			}
			if pipe.tlsConn != nil {
				_ = pipe.tlsConn.SetWriteDeadline(time.Time{})
			}
			pipe.writeMu.Unlock()

			if wErr != nil {
				sess.removeSEPipe(pipe)
			}
		}

		for {
			pkt := ep.ReadContext(bgCtx)
			if pkt == nil {
				return
			}
			sess.seLastActiveNano.Store(time.Now().UnixNano())
			batch[0] = pkt
			nBatch := 1
			for nBatch < 128 {
				nextPkt := ep.Read()
				if nextPkt == nil {
					break
				}
				batch[nBatch] = nextPkt
				nBatch++
			}

			if sess.seUDPOnly {
				if sess.seUDP == nil || !sess.seUDP.isReady() {
					for i := 0; i < nBatch; i++ {
						batch[i].DecRef()
						batch[i] = nil
					}
					return
				}
				gw := sess.gwMAC.Load().([6]byte)
				copy(udpEthBuf[0:6], gw[:])
				for i := 0; i < nBatch; i++ {
					p := batch[i]
					batch[i] = nil
					v := p.ToView()
					ipData := v.AsSlice()
					if 14+len(ipData) <= len(udpEthBuf) {
						clampIPv4TCPMSSInPlace(ipData, mss)
						copy(udpEthBuf[14:], ipData)
						if err := sess.seUDP.sendFrame(udpEthBuf[:14+len(ipData)]); err != nil {
							v.Release()
							p.DecRef()
							for j := i + 1; j < nBatch; j++ {
								batch[j].DecRef()
								batch[j] = nil
							}
							return
						}
					}
					v.Release()
					p.DecRef()
				}
				continue
			}

			rem := batch[:nBatch]
			txPipes := sess.snapshotActiveSETxPipes(pipesBuf[:0])
			nPipes := len(txPipes)
			if nPipes == 0 {
				for i := range rem {
					rem[i].DecRef()
					rem[i] = nil
				}
				return
			}
			if nPipes > len(buckets) {
				nPipes = len(buckets)
			}

			if nPipes == 1 {
				flushBucket(txPipes[0], rem)
				continue
			}

			for i := 0; i < nPipes; i++ {
				buckets[i] = buckets[i][:0]
			}
			for i := range rem {
				p := rem[i]
				rem[i] = nil
				v := p.ToView()
				idx := int(ipv4FlowHash(v.AsSlice()) % uint32(nPipes))
				v.Release()
				buckets[idx] = append(buckets[idx], p)
			}
			for i := 0; i < nPipes; i++ {
				flushBucket(txPipes[i], buckets[i])
			}
		}
	}()

	var lease dhcpLease
	select {
	case lease = <-ipReady:
	case <-sess.dead:
		markDead()
		return nil, activePort, fmt.Errorf("阶段[4-DHCP]: SoftEther 隧道在握手中提前断开")
	case <-time.After(6000 * time.Millisecond):
		markDead()
		return nil, activePort, fmt.Errorf("阶段[4-DHCP]: SoftEther Virtual DHCP 分配 IP 超时")
	}

	_ = s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: lease.ip, PrefixLen: lease.prefixLen},
	}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	handshakeSucceeded.Store(true)
	slotBackoff.Delete(slotKey)
	if autoBind {
		bindSlotSession(baseKey, slotKey, sess)
	}
	sess.startSERoamPrewarmWatcher(serverDest, dialer, baseKey, slotKey)
	return sess, activePort, nil
}

func resolveFast(ctx context.Context, dialer internet.Dialer, sess *sstpSession, domain string) ([]byte, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if cached, ok := dnsCache.Load(domain); ok {
		if entry, ok := cached.(dnsEntry); ok && time.Now().Before(entry.expire) && len(entry.ip) == 4 {
			return entry.ip, nil
		}
	}
	return ovpnFastResolveIPv4(ctx, dialer, sess, domain)
}

func handleVPNGateFixedNode(ctx context.Context, serverDest net.Destination, targetDest net.Destination, link *transport.Link, dialer internet.Dialer) error {
	sess, err := getOrCreateSSTPSession(ctx, serverDest, targetDest, dialer)
	if err != nil {
		return err
	}

	var targetIP []byte
	if targetDest.Address.Family().IsIP() {
		targetIP = targetDest.Address.IP().To4()
	} else if targetDest.Address.Family().IsDomain() {
		ip, err := resolveFast(ctx, dialer, sess, targetDest.Address.Domain())
		if err != nil {
			return err
		}
		targetIP = ip
	}
	if len(targetIP) != 4 {
		return fmt.Errorf("仅支持 IPv4 目标地址")
	}

	if targetDest.Network == net.Network_UDP {
		uConn, err := gonet.DialUDP(sess.s, nil, &tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFromSlice(targetIP),
			Port: uint16(targetDest.Port),
		}, ipv4.ProtocolNumber)
		if err != nil {
			return err
		}
		defer uConn.Close()

		downErrCh := make(chan error, 1)
		upErrCh := make(chan error, 1)

		go func() {
			for {
				_ = uConn.SetReadDeadline(time.Now().Add(60 * time.Second))
				item := buf.New()
				n, rErr := uConn.Read(item.Extend(buf.Size))
				if n > 0 {
					item.Resize(0, int32(n))
					item.UDP = &targetDest
					mb := buf.MultiBuffer{item}
					if wErr := link.Writer.WriteMultiBuffer(mb); wErr != nil {
						buf.ReleaseMulti(mb)
						downErrCh <- wErr
						return
					}
				} else {
					item.Release()
				}
				if rErr != nil {
					downErrCh <- rErr
					return
				}
			}
		}()

		go func() {
			for {
				mb, rErr := link.Reader.ReadMultiBuffer()
				if !mb.IsEmpty() {
					var wErr error
					for _, b := range mb {
						_ = uConn.SetReadDeadline(time.Now().Add(60 * time.Second))
						if _, err := uConn.Write(b.Bytes()); err != nil {
							wErr = err
							break
						}
					}
					buf.ReleaseMulti(mb)
					if wErr != nil {
						upErrCh <- wErr
						return
					}
				}
				if rErr != nil {
					upErrCh <- rErr
					return
				}
			}
		}()

		select {
		case err := <-downErrCh:
			if err != nil && errors.Cause(err) != io.EOF {
				return err
			}
		case err := <-upErrCh:
			if err != nil && errors.Cause(err) != io.EOF {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	}

	if targetDest.Network != net.Network_TCP {
		return fmt.Errorf("不支持的目标传输协议: %v", targetDest.Network)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 6500*time.Millisecond)
	gConn, err := gonet.DialContextTCP(dialCtx, sess.s, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFromSlice(targetIP),
		Port: uint16(targetDest.Port),
	}, ipv4.ProtocolNumber)
	cancel()
	if err != nil {
		return err
	}
	defer gConn.Close()

	downErrCh := make(chan error, 1)
	upErrCh := make(chan error, 1)

	go func() {
		for {
			item := buf.New()
			n, rErr := gConn.Read(item.Extend(buf.Size))
			if n > 0 {
				item.Resize(0, int32(n))
				mb := buf.MultiBuffer{item}
				if wErr := link.Writer.WriteMultiBuffer(mb); wErr != nil {
					buf.ReleaseMulti(mb)
					downErrCh <- wErr
					return
				}
			} else {
				item.Release()
			}
			if rErr != nil {
				downErrCh <- rErr
				return
			}
		}
	}()

	go func() {
		for {
			mb, rErr := link.Reader.ReadMultiBuffer()
			if !mb.IsEmpty() {
				var wErr error
				for _, b := range mb {
					if _, err := gConn.Write(b.Bytes()); err != nil {
						wErr = err
						break
					}
				}
				buf.ReleaseMulti(mb)
				if wErr != nil {
					upErrCh <- wErr
					return
				}
			}
			if rErr != nil {
				if errors.Cause(rErr) == io.EOF {
					_ = gConn.CloseWrite()
				}
				upErrCh <- rErr
				return
			}
		}
	}()

	for upDone, downDone := false, false; !downDone; {
		select {
		case err := <-downErrCh:
			downDone = true
			if err != nil && errors.Cause(err) != io.EOF {
				return err
			}
		case err := <-upErrCh:
			if !upDone {
				upDone = true
				if err != nil && errors.Cause(err) != io.EOF {
					return err
				}
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
"""
    with open(vg_file, "w", encoding="utf-8") as f:
        f.write(vg_src)

    client_go = os.path.join(socks_dir, "client.go")
    with open(client_go, "r", encoding="utf-8") as f:
        c_code = f.read()

    hook_snippet = """
\tif isVPNGateServer(server) {
\t\treturn handleVPNGateFixedNode(ctx, server.Destination, destination, link, dialer)
\t}
"""
    if "handleVPNGateFixedNode" not in c_code:
        new_code, n = re.subn(
            r"(func\s*\(c\s*\*Client\)\s*Process\s*\([^)]*\)[^{]*\{[\s\S]*?server\s*:=\s*[^\n]+)",
            r"\1\n" + hook_snippet,
            c_code,
            count=1,
        )
        if n == 0:
            raise RuntimeError("❌ 未能在 proxy/socks/client.go 的 Process 函数中匹配到 server 变量赋值行！")
        with open(client_go, "w", encoding="utf-8") as f:
            f.write(new_code)
        print("  ✔ [VPNGate 严格协议隔离主引擎] 成功注入")

# =========================================================================
# 7. 注入 VPNGate OpenVPN 严格协议引擎 (250ms UDP ARQ + 隧道优先 DNS + 动态 MTU/MSS)
# =========================================================================
if os.path.exists(socks_dir):
    ovpn_file = os.path.join(socks_dir, "vpngate_openvpn.go")
    ovpn_src = r"""package socks

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type parsedOVPNConfig struct {
	mode       string
	tcpPort    uint16
	udpPort    uint16
	cipherName string
	authName   string
	compLZO    bool
}

var (
	ovpnConfigCache sync.Map
	ovpnProtoCache  sync.Map

	ovpnBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 4096)
			return &b
		},
	}
	ovpnBatchPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65536)
			return &b
		},
	}
)

type ovpnSFCall[T any] struct {
	wg  sync.WaitGroup
	val T
	err error
}

type ovpnSingleflight[T any] struct {
	mu sync.Mutex
	m  map[string]*ovpnSFCall[T]
}

func (g *ovpnSingleflight[T]) Do(key string, fn func() (T, error)) (T, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*ovpnSFCall[T])
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := new(ovpnSFCall[T])
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	c.val, c.err = fn()
	c.wg.Done()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
	return c.val, c.err
}

var (
	ovpnDialSF ovpnSingleflight[*sstpSession]
	ovpnDNSSF  ovpnSingleflight[[]byte]
)

func pickAnyLiveSession() *sstpSession {
	var found *sstpSession
	fastSessMap.Range(func(key, value any) bool {
		if s, ok := value.(*sstpSession); ok && isAlive(s) && s.s != nil {
			found = s
			return false
		}
		fastSessMap.Delete(key)
		return true
	})
	if found != nil {
		return found
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	for _, s := range sessPool {
		if isAlive(s) && s.s != nil {
			return s
		}
	}
	return nil
}

func buildDNSQueryA(domain string) ([]byte, uint16, error) {
	var txIDBuf [2]byte
	_, _ = rand.Read(txIDBuf[:])
	txID := binary.BigEndian.Uint16(txIDBuf[:])
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr[:])
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, fmt.Errorf("bad domain: %s", domain)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01})
	return buf.Bytes(), txID, nil
}

func parseDNSResponseIPv4(pkt []byte, expectedTxID uint16) ([]byte, uint32, error) {
	if len(pkt) < 12 || binary.BigEndian.Uint16(pkt[0:2]) != expectedTxID {
		return nil, 0, fmt.Errorf("bad dns header")
	}
	qdcount := int(binary.BigEndian.Uint16(pkt[4:6]))
	ancount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if ancount == 0 {
		return nil, 0, fmt.Errorf("no answer")
	}
	pos := 12
	skipName := func(p int) (int, bool) {
		for p < len(pkt) {
			l := int(pkt[p])
			if l == 0 {
				return p + 1, true
			}
			if (l & 0xc0) == 0xc0 {
				return p + 2, p+1 < len(pkt)
			}
			p += 1 + l
		}
		return 0, false
	}
	var ok bool
	for i := 0; i < qdcount; i++ {
		if pos, ok = skipName(pos); !ok || pos+4 > len(pkt) {
			return nil, 0, fmt.Errorf("bad qd")
		}
		pos += 4
	}
	for i := 0; i < ancount; i++ {
		if pos, ok = skipName(pos); !ok || pos+10 > len(pkt) {
			return nil, 0, fmt.Errorf("bad an")
		}
		rtype := binary.BigEndian.Uint16(pkt[pos : pos+2])
		rclass := binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
		ttl := binary.BigEndian.Uint32(pkt[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(pkt[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(pkt) {
			return nil, 0, fmt.Errorf("bad rdata")
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			ip := make([]byte, 4)
			copy(ip, pkt[pos:pos+4])
			return ip, ttl, nil
		}
		pos += rdlen
	}
	return nil, 0, fmt.Errorf("no ipv4")
}

func queryUDP53OnStack(ctx context.Context, s *stack.Stack, dnsIP [4]byte, query []byte, txID uint16) ([]byte, uint32, error) {
	conn, err := gonet.DialUDP(s, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dnsIP), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	dl := time.Now().Add(3500 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(query); err != nil {
		return nil, 0, err
	}
	var resp [512]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return nil, 0, err
	}
	return parseDNSResponseIPv4(resp[:n], txID)
}

func queryTCP53OnStack(ctx context.Context, s *stack.Stack, dnsIP [4]byte, query []byte, txID uint16) ([]byte, uint32, error) {
	dCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	conn, err := gonet.DialContextTCP(dCtx, s, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dnsIP), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	tcpReq := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpReq[0:2], uint16(len(query)))
	copy(tcpReq[2:], query)
	if _, err := conn.Write(tcpReq); err != nil {
		return nil, 0, err
	}
	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		return nil, 0, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if msgLen < 12 || msgLen > 4096 {
		return nil, 0, fmt.Errorf("bad tcp53 len")
	}
	resp := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, 0, err
	}
	return parseDNSResponseIPv4(resp, txID)
}

func queryPersistentOuterDoT(ctx context.Context, dialer internet.Dialer, sess *sstpSession, query []byte, txID uint16) ([]byte, uint32, error) {
	if dialer == nil || sess == nil {
		return nil, 0, fmt.Errorf("nil dialer or session")
	}
	tcpReq := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpReq[0:2], uint16(len(query)))
	copy(tcpReq[2:], query)

	sess.dotMu.Lock()
	defer sess.dotMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}

	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if sess.dotConn == nil {
			rawConn, err := dialer.Dial(ctx, net.TCPDestination(net.ParseAddress("8.8.8.8"), 853))
			if err != nil {
				return nil, 0, err
			}
			trySetTCPNoDelay(rawConn)
			tc := tls.Client(rawConn, &tls.Config{
				ServerName:         "dns.google",
				InsecureSkipVerify: true,
				ClientSessionCache: tlsSessionCache,
			})
			if hErr := RunWithWatchdog(rawConn, 4000*time.Millisecond, func() error {
				return tc.Handshake()
			}); hErr != nil {
				_ = rawConn.Close()
				return nil, 0, hErr
			}
			sess.dotConn = tc
		}

		tc := sess.dotConn
		_ = tc.SetDeadline(time.Now().Add(2500 * time.Millisecond))
		_, wErr := tc.Write(tcpReq)
		if wErr != nil {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		var lenHdr [2]byte
		if _, rErr := io.ReadFull(tc, lenHdr[:]); rErr != nil {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		msgLen := int(binary.BigEndian.Uint16(lenHdr[:]))
		if msgLen < 12 || msgLen > 4096 {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		resp := make([]byte, msgLen)
		if _, rErr := io.ReadFull(tc, resp); rErr != nil {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		_ = tc.SetDeadline(time.Time{})
		return parseDNSResponseIPv4(resp, txID)
	}
	return nil, 0, fmt.Errorf("persistent dot failed")
}

func ovpnFastResolveIPv4(ctx context.Context, dialer internet.Dialer, sess *sstpSession, host string) ([]byte, error) {
	return ovpnDNSSF.Do(host, func() ([]byte, error) {
		if cached, ok := dnsCache.Load(host); ok {
			if entry, ok := cached.(dnsEntry); ok && time.Now().Before(entry.expire) && len(entry.ip) == 4 {
				return entry.ip, nil
			}
		}
		activeSess := sess
		if !isAlive(activeSess) || activeSess.s == nil {
			activeSess = pickAnyLiveSession()
		}
		if activeSess == nil || activeSess.s == nil {
			return nil, fmt.Errorf("no active tunnel stack for dns: %s", host)
		}
		query, txID, err := buildDNSQueryA(host)
		if err != nil {
			return nil, err
		}
		type dnsRes struct {
			ip  []byte
			ttl uint32
			err error
		}

		dnsServers := [][4]byte{{1, 1, 1, 1}, {8, 8, 8, 8}}
		if activeSess.hasDHCPDNS.Load() {
			dnsServers = append([][4]byte{activeSess.dhcpDNS}, dnsServers...)
		}

		totalProbes := len(dnsServers) + 2
		resCh := make(chan dnsRes, totalProbes)
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
		defer probeCancel()

		for _, srv := range dnsServers {
			go func(ip [4]byte) {
				resIP, ttl, qErr := queryUDP53OnStack(probeCtx, activeSess.s, ip, query, txID)
				resCh <- dnsRes{ip: resIP, ttl: ttl, err: qErr}
			}(srv)
		}

		go func() {
			select {
			case <-time.After(900 * time.Millisecond):
			case <-probeCtx.Done():
				resCh <- dnsRes{err: probeCtx.Err()}
				return
			}
			resIP, ttl, qErr := queryPersistentOuterDoT(probeCtx, dialer, activeSess, query, txID)
			resCh <- dnsRes{ip: resIP, ttl: ttl, err: qErr}
		}()
		go func() {
			resIP, ttl, qErr := queryTCP53OnStack(probeCtx, activeSess.s, [4]byte{1, 1, 1, 1}, query, txID)
			resCh <- dnsRes{ip: resIP, ttl: ttl, err: qErr}
		}()

		var lastErr error
		for i := 0; i < totalProbes; i++ {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-probeCtx.Done():
				return nil, fmt.Errorf("tunnel dns timeout for %s", host)
			case r := <-resCh:
				if r.err == nil && len(r.ip) == 4 {
					ttlDur := time.Duration(r.ttl) * time.Second
					if ttlDur < 10*time.Minute {
						ttlDur = 30 * time.Minute
					}
					dnsCache.Store(host, dnsEntry{ip: r.ip, expire: time.Now().Add(ttlDur)})
					return r.ip, nil
				}
				lastErr = r.err
			}
		}
		return nil, lastErr
	})
}

func getOrDefaultOVPNConfig(baseKey string) *parsedOVPNConfig {
	if v, ok := ovpnConfigCache.Load(baseKey); ok {
		return v.(*parsedOVPNConfig)
	}
	return &parsedOVPNConfig{mode: "default", cipherName: "AES-128-CBC", authName: "SHA1"}
}

func cacheOVPNFromPassword(baseKey, password string) {
	pw := strings.TrimSpace(password)
	if pw == "" || pw == "vpn" {
		return
	}
	if _, exists := ovpnConfigCache.Load(baseKey); exists {
		return
	}
	if strings.HasPrefix(pw, "tcp:") {
		if p, err := strconv.Atoi(strings.TrimPrefix(pw, "tcp:")); err == nil && p > 0 && p <= 65535 {
			ovpnConfigCache.Store(baseKey, &parsedOVPNConfig{mode: "tcp", tcpPort: uint16(p), cipherName: "AES-128-CBC", authName: "SHA1"})
		}
		return
	}
	if strings.HasPrefix(pw, "udp:") {
		if p, err := strconv.Atoi(strings.TrimPrefix(pw, "udp:")); err == nil && p > 0 && p <= 65535 {
			ovpnConfigCache.Store(baseKey, &parsedOVPNConfig{mode: "udp", udpPort: uint16(p), cipherName: "AES-128-CBC", authName: "SHA1"})
		}
		return
	}
	if strings.HasPrefix(pw, "both:") {
		parts := strings.Split(strings.TrimPrefix(pw, "both:"), ":")
		if len(parts) == 2 {
			tp, e1 := strconv.Atoi(parts[0])
			up, e2 := strconv.Atoi(parts[1])
			if e1 == nil && e2 == nil && tp > 0 && tp <= 65535 && up > 0 && up <= 65535 {
				ovpnConfigCache.Store(baseKey, &parsedOVPNConfig{mode: "both", tcpPort: uint16(tp), udpPort: uint16(up), cipherName: "AES-128-CBC", authName: "SHA1"})
			}
		}
		return
	}
	if strings.HasPrefix(pw, "ovpn:") {
		encoded := strings.TrimPrefix(pw, "ovpn:")
		var raw []byte
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
			if b, err := enc.DecodeString(encoded); err == nil {
				raw = b
				break
			}
		}
		if len(raw) > 2 && raw[0] == 0x78 {
			if zr, zErr := zlib.NewReader(bytes.NewReader(raw)); zErr == nil {
				if unz, rErr := io.ReadAll(zr); rErr == nil {
					raw = unz
				}
				_ = zr.Close()
			}
		}
		if len(raw) > 0 {
			if cfg := parseOVPNText(string(raw)); cfg != nil {
				ovpnConfigCache.Store(baseKey, cfg)
			}
		}
	}
}

func parseOVPNText(text string) *parsedOVPNConfig {
	cfg := &parsedOVPNConfig{mode: "default", cipherName: "AES-128-CBC", authName: "SHA1"}
	hasTCP, hasUDP := false, false
	var remotePort uint16
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "proto":
			p := strings.ToLower(f[1])
			hasTCP = hasTCP || strings.HasPrefix(p, "tcp")
			hasUDP = hasUDP || strings.HasPrefix(p, "udp")
		case "remote":
			if len(f) >= 3 {
				if p, err := strconv.Atoi(f[2]); err == nil && p > 0 && p <= 65535 {
					remotePort = uint16(p)
				}
			}
		case "cipher", "data-ciphers":
			if strings.Contains(f[1], "256") {
				cfg.cipherName = "AES-256-CBC"
			}
		case "auth":
			if strings.EqualFold(f[1], "SHA256") {
				cfg.authName = "SHA256"
			}
		}
	}
	if hasUDP && !hasTCP && remotePort > 0 {
		cfg.mode, cfg.udpPort = "udp", remotePort
	} else if remotePort > 0 {
		cfg.tcpPort = remotePort
	}
	return cfg
}

type ovpnPacketIO interface {
	ReadPacket() ([]byte, error)
	WritePacket(pkt []byte) error
	WriteRawStream(raw []byte) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

type tcpPacketIO struct {
	raw     net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
}

func (t *tcpPacketIO) ReadPacket() ([]byte, error) {
	var lenHdr [2]byte
	if _, err := io.ReadFull(t.br, lenHdr[:]); err != nil {
		return nil, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if pktLen <= 0 || pktLen > 16384 {
		return nil, fmt.Errorf("bad tcp pkt len: %d", pktLen)
	}
	pkt := make([]byte, pktLen)
	if _, err := io.ReadFull(t.br, pkt); err != nil {
		return nil, err
	}
	return pkt, nil
}

func (t *tcpPacketIO) WritePacket(pkt []byte) error {
	totalLen := 2 + len(pkt)
	if totalLen <= 4096 {
		bufPtr := ovpnBufPool.Get().(*[]byte)
		defer ovpnBufPool.Put(bufPtr)
		out := (*bufPtr)[:totalLen]
		binary.BigEndian.PutUint16(out[0:2], uint16(len(pkt)))
		copy(out[2:], pkt)
		t.writeMu.Lock()
		defer t.writeMu.Unlock()
		_, err := t.raw.Write(out)
		return err
	}
	out := make([]byte, totalLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(pkt)))
	copy(out[2:], pkt)
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_, err := t.raw.Write(out)
	return err
}

func (t *tcpPacketIO) WriteRawStream(raw []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_, err := t.raw.Write(raw)
	return err
}

func (t *tcpPacketIO) Close() error                        { return t.raw.Close() }
func (t *tcpPacketIO) LocalAddr() net.Addr                 { return t.raw.LocalAddr() }
func (t *tcpPacketIO) RemoteAddr() net.Addr                { return t.raw.RemoteAddr() }
func (t *tcpPacketIO) SetDeadline(tm time.Time) error      { return t.raw.SetDeadline(tm) }
func (t *tcpPacketIO) SetReadDeadline(tm time.Time) error  { return t.raw.SetReadDeadline(tm) }
func (t *tcpPacketIO) SetWriteDeadline(tm time.Time) error { return t.raw.SetWriteDeadline(tm) }

type udpPacketIO struct {
	raw     net.Conn
	writeMu sync.Mutex
}

func (u *udpPacketIO) ReadPacket() ([]byte, error) {
	bufPtr := ovpnBufPool.Get().(*[]byte)
	defer ovpnBufPool.Put(bufPtr)
	n, err := u.raw.Read(*bufPtr)
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, fmt.Errorf("empty udp packet")
	}
	pkt := make([]byte, n)
	copy(pkt, (*bufPtr)[:n])
	return pkt, nil
}

func (u *udpPacketIO) WritePacket(pkt []byte) error {
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	_, err := u.raw.Write(pkt)
	return err
}

func (u *udpPacketIO) WriteRawStream(raw []byte) error     { return u.WritePacket(raw) }
func (u *udpPacketIO) Close() error                        { return u.raw.Close() }
func (u *udpPacketIO) LocalAddr() net.Addr                 { return u.raw.LocalAddr() }
func (u *udpPacketIO) RemoteAddr() net.Addr                { return u.raw.RemoteAddr() }
func (u *udpPacketIO) SetDeadline(tm time.Time) error      { return u.raw.SetDeadline(tm) }
func (u *udpPacketIO) SetReadDeadline(tm time.Time) error  { return u.raw.SetReadDeadline(tm) }
func (u *udpPacketIO) SetWriteDeadline(tm time.Time) error { return u.raw.SetWriteDeadline(tm) }

type unackedCtrlPkt struct {
	pkt      []byte
	lastSent time.Time
}

type ovpnControlConn struct {
	pktIO         ovpnPacketIO
	isUDP         bool
	localSID      [8]byte
	remoteSID     [8]byte
	hasRemote     atomic.Bool
	handshakeDone atomic.Bool
	lastRxNano    atomic.Int64

	mu         sync.Mutex
	outPktID   uint32
	unacked    map[uint32]*unackedCtrlPkt
	nextRecvID uint32
	outOfOrder map[uint32][]byte
	readBuf    []byte
	closed     bool
	closeErr   error

	notifyCh     chan struct{}
	resetAckCh   chan struct{}
	resetAckOnce sync.Once
	stopARQ      chan struct{}
	stopARQOnce  sync.Once

	cbMu         sync.RWMutex
	onDataPacket func([]byte)
	onConnClosed func()
}

func newOVPNControlConn(pktIO ovpnPacketIO, isUDP bool) *ovpnControlConn {
	c := &ovpnControlConn{
		pktIO:      pktIO,
		isUDP:      isUDP,
		unacked:    make(map[uint32]*unackedCtrlPkt),
		outOfOrder: make(map[uint32][]byte),
		notifyCh:   make(chan struct{}, 1),
		resetAckCh: make(chan struct{}),
		stopARQ:    make(chan struct{}),
	}
	c.lastRxNano.Store(time.Now().UnixNano())
	_, _ = rand.Read(c.localSID[:])
	go c.readerLoop()
	if isUDP {
		go c.arqRetransmitLoop()
	}
	return c
}

func (c *ovpnControlConn) stopRetransmit() {
	c.stopARQOnce.Do(func() { close(c.stopARQ) })
}

func (c *ovpnControlConn) fail(err error) {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.closeErr = err
	}
	c.mu.Unlock()
	c.stopRetransmit()
	select {
	case c.notifyCh <- struct{}{}:
	default:
	}
	c.cbMu.RLock()
	closedCb := c.onConnClosed
	c.cbMu.RUnlock()
	if closedCb != nil {
		closedCb()
	}
}

func (c *ovpnControlConn) readerLoop() {
	for {
		pkt, err := c.pktIO.ReadPacket()
		if err != nil {
			c.fail(err)
			return
		}
		c.lastRxNano.Store(time.Now().UnixNano())
		if len(pkt) < 1 {
			continue
		}
		opcode := pkt[0] >> 3
		if opcode == 6 || opcode == 9 {
			c.cbMu.RLock()
			dataCb := c.onDataPacket
			c.cbMu.RUnlock()
			if dataCb != nil {
				dataCb(pkt)
			}
			continue
		}
		if opcode == 4 || opcode == 5 || opcode == 8 {
			c.handleControlFrame(opcode, pkt)
		}
	}
}

func (c *ovpnControlConn) arqRetransmitLoop() {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopARQ:
			return
		case <-ticker.C:
			var toResend [][]byte
			now := time.Now()
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return
			}
			for id := uint32(0); id <= c.outPktID; id++ {
				if item, ok := c.unacked[id]; ok && now.Sub(item.lastSent) >= 650*time.Millisecond {
					item.lastSent = now
					toResend = append(toResend, item.pkt)
				}
			}
			c.mu.Unlock()
			for _, p := range toResend {
				_ = c.pktIO.WritePacket(p)
			}
		}
	}
}

func (c *ovpnControlConn) sendAck(remotePktID uint32) {
	if !c.hasRemote.Load() {
		return
	}
	pkt := make([]byte, 22)
	pkt[0] = (5 << 3)
	copy(pkt[1:9], c.localSID[:])
	pkt[9] = 1
	binary.BigEndian.PutUint32(pkt[10:14], remotePktID)
	copy(pkt[14:22], c.remoteSID[:])
	_ = c.pktIO.WritePacket(pkt)
}

func (c *ovpnControlConn) handleControlFrame(opcode byte, pkt []byte) {
	if len(pkt) < 10 {
		return
	}
	ackLen := int(pkt[9])
	pos := 10 + 4*ackLen
	if len(pkt) < pos {
		return
	}
	c.mu.Lock()
	if !c.hasRemote.Load() {
		copy(c.remoteSID[:], pkt[1:9])
		c.hasRemote.Store(true)
	}
	for i := 0; i < ackLen; i++ {
		delete(c.unacked, binary.BigEndian.Uint32(pkt[10+4*i:14+4*i]))
	}
	c.mu.Unlock()

	if ackLen > 0 {
		pos += 8
	}
	if opcode == 5 || pos+4 > len(pkt) {
		return
	}
	remotePktID := binary.BigEndian.Uint32(pkt[pos : pos+4])
	pos += 4
	c.sendAck(remotePktID)

	c.mu.Lock()
	if remotePktID < c.nextRecvID {
		c.mu.Unlock()
		return
	}
	if opcode == 8 {
		if remotePktID == c.nextRecvID {
			c.nextRecvID++
		}
		c.mu.Unlock()
		c.resetAckOnce.Do(func() { close(c.resetAckCh) })
		return
	}
	if pos < len(pkt) {
		if remotePktID == c.nextRecvID || len(c.outOfOrder) < 128 {
			payload := make([]byte, len(pkt)-pos)
			copy(payload, pkt[pos:])
			c.outOfOrder[remotePktID] = payload
		}
	} else if remotePktID == c.nextRecvID {
		c.nextRecvID++
	}
	appended := false
	for {
		chunk, ok := c.outOfOrder[c.nextRecvID]
		if !ok {
			break
		}
		c.readBuf = append(c.readBuf, chunk...)
		delete(c.outOfOrder, c.nextRecvID)
		c.nextRecvID++
		appended = true
	}
	c.mu.Unlock()
	if appended {
		select {
		case c.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (c *ovpnControlConn) sendHardReset(ctx context.Context) error {
	pkt := make([]byte, 14)
	pkt[0] = (7 << 3)
	copy(pkt[1:9], c.localSID[:])
	c.mu.Lock()
	c.outPktID = 0
	if c.isUDP {
		c.unacked[0] = &unackedCtrlPkt{pkt: pkt, lastSent: time.Now()}
	}
	c.mu.Unlock()
	if err := c.pktIO.WritePacket(pkt); err != nil {
		return err
	}
	select {
	case <-c.resetAckCh:
		return nil
	case <-c.notifyCh:
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		if err != nil {
			return err
		}
		return fmt.Errorf("closed before reset ack")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *ovpnControlConn) Write(b []byte) (int, error) {
	total := len(b)
	for len(b) > 0 {
		chunk := len(b)
		if chunk > 800 {
			chunk = 800
		}
		c.mu.Lock()
		if c.closed {
			err := c.closeErr
			c.mu.Unlock()
			return 0, err
		}
		c.outPktID++
		pktID := c.outPktID
		pkt := make([]byte, 14+chunk)
		pkt[0] = (4 << 3)
		copy(pkt[1:9], c.localSID[:])
		binary.BigEndian.PutUint32(pkt[10:14], pktID)
		copy(pkt[14:], b[:chunk])
		if c.isUDP {
			c.unacked[pktID] = &unackedCtrlPkt{pkt: pkt, lastSent: time.Now()}
		}
		c.mu.Unlock()
		if err := c.pktIO.WritePacket(pkt); err != nil {
			return 0, err
		}
		b = b[chunk:]
	}
	return total, nil
}

func (c *ovpnControlConn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.readBuf) > 0 {
			n := copy(b, c.readBuf)
			c.readBuf = c.readBuf[n:]
			c.mu.Unlock()
			return n, nil
		}
		if c.closed {
			err := c.closeErr
			c.mu.Unlock()
			if err == nil {
				err = io.EOF
			}
			return 0, err
		}
		c.mu.Unlock()
		<-c.notifyCh
	}
}

func (c *ovpnControlConn) Close() error {
	c.fail(io.ErrClosedPipe)
	return c.pktIO.Close()
}
func (c *ovpnControlConn) LocalAddr() net.Addr                 { return c.pktIO.LocalAddr() }
func (c *ovpnControlConn) RemoteAddr() net.Addr                { return c.pktIO.RemoteAddr() }
func (c *ovpnControlConn) SetDeadline(t time.Time) error       { return c.pktIO.SetDeadline(t) }
func (c *ovpnControlConn) SetReadDeadline(t time.Time) error   { return c.pktIO.SetReadDeadline(t) }
func (c *ovpnControlConn) SetWriteDeadline(t time.Time) error  { return c.pktIO.SetWriteDeadline(t) }

func openvpnPRF(secret, label, seed []byte, outLen int) []byte {
	fullSeed := append(append([]byte{}, label...), seed...)
	half := (len(secret) + 1) / 2
	s1, s2 := secret[:half], secret[len(secret)/2:]
	pHash := func(newHash func() hash.Hash, key []byte) []byte {
		var out []byte
		macA := hmac.New(newHash, key)
		macA.Write(fullSeed)
		a := macA.Sum(nil)
		for len(out) < outLen {
			mac := hmac.New(newHash, key)
			mac.Write(a)
			mac.Write(fullSeed)
			out = append(out, mac.Sum(nil)...)
			nextA := hmac.New(newHash, key)
			nextA.Write(a)
			a = nextA.Sum(nil)
		}
		return out[:outLen]
	}
	b1, b2 := pHash(md5.New, s1), pHash(sha1.New, s2)
	res := make([]byte, outLen)
	for i := 0; i < outLen; i++ {
		res[i] = b1[i] ^ b2[i]
	}
	return res
}

func clampIPv4TCPMSSInPlace(ipPkt []byte, maxMSS uint16) {
	if len(ipPkt) < 40 || (ipPkt[0]>>4) != 4 || ipPkt[9] != 6 {
		return
	}
	totLen := int(binary.BigEndian.Uint16(ipPkt[2:4]))
	if totLen < 40 || totLen > len(ipPkt) {
		return
	}
	ipPkt = ipPkt[:totLen]
	ihl := int(ipPkt[0]&0x0f) * 4
	if ihl < 20 || totLen < ihl+20 || (ipPkt[ihl+13]&0x02) == 0 {
		return
	}
	doff := int(ipPkt[ihl+12]>>4) * 4
	if doff <= 20 || totLen < ihl+doff {
		return
	}
	modified := false
	for i := ihl + 20; i < ihl+doff; {
		kind := ipPkt[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= ihl+doff {
			break
		}
		optLen := int(ipPkt[i+1])
		if optLen < 2 || i+optLen > ihl+doff {
			break
		}
		if kind == 2 && optLen == 4 {
			if binary.BigEndian.Uint16(ipPkt[i+2:i+4]) > maxMSS {
				binary.BigEndian.PutUint16(ipPkt[i+2:i+4], maxMSS)
				modified = true
			}
			break
		}
		i += optLen
	}
	if !modified {
		return
	}
	ipPkt[ihl+16], ipPkt[ihl+17] = 0, 0
	tcpLen := totLen - ihl
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ipPkt[i : i+2]))
	}
	sum += 6 + uint32(tcpLen)
	for i := ihl; i+1 < totLen; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ipPkt[i : i+2]))
	}
	if tcpLen%2 == 1 {
		sum += uint32(ipPkt[totLen-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(ipPkt[ihl+16:ihl+18], ^uint16(sum))
}

func dialOpenVPNSession(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, cfg *parsedOVPNConfig, useUDP bool, handshakeTimeout time.Duration) (*sstpSession, error) {
	if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
		return existing, nil
	}
	protoTag := "tcp"
	if useUDP {
		protoTag = "udp"
	}
	return ovpnDialSF.Do(slotKey+"|"+protoTag, func() (*sstpSession, error) {
		if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
			return existing, nil
		}
		return dialOpenVPNSessionCore(serverDest, dialer, baseKey, slotKey, cfg, useUDP, handshakeTimeout)
	})
}

func dialOpenVPNSessionCore(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, cfg *parsedOVPNConfig, useUDP bool, handshakeTimeout time.Duration) (*sstpSession, error) {
	if err := acquireProbeSlot(context.Background()); err != nil {
		return nil, err
	}
	defer releaseProbeSlot()

	bgCtx := context.Background()
	connCtx, connCancel := context.WithCancel(bgCtx)
	var handshakeSucceeded atomic.Bool
	defer func() {
		if !handshakeSucceeded.Load() {
			connCancel()
		}
	}()

	handshakeCtx, handshakeCancel := context.WithTimeout(bgCtx, handshakeTimeout)
	defer handshakeCancel()

	var targetDest net.Destination
	if useUDP {
		uPort := serverDest.Port
		if cfg.udpPort > 0 {
			uPort = net.Port(cfg.udpPort)
		}
		targetDest = net.UDPDestination(serverDest.Address, uPort)
	} else {
		tPort := serverDest.Port
		if cfg.tcpPort > 0 {
			tPort = net.Port(cfg.tcpPort)
		}
		targetDest = net.TCPDestination(serverDest.Address, tPort)
	}

	var ctrlMu sync.Mutex
	var ctrl *ovpnControlConn
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-handshakeCtx.Done():
			if !handshakeSucceeded.Load() {
				connCancel()
				ctrlMu.Lock()
				c := ctrl
				ctrlMu.Unlock()
				if c != nil {
					_ = c.Close()
				}
			}
		case <-stopWatch:
		}
	}()

	rawConn, err := dialer.Dial(connCtx, targetDest)
	if err != nil {
		return nil, err
	}
	if !useUDP {
		trySetTCPNoDelay(rawConn)
	}

	var pktIO ovpnPacketIO
	if useUDP {
		pktIO = &udpPacketIO{raw: rawConn}
	} else {
		pktIO = &tcpPacketIO{raw: rawConn, br: bufio.NewReaderSize(rawConn, 262144)}
	}

	cInstance := newOVPNControlConn(pktIO, useUDP)
	ctrlMu.Lock()
	ctrl = cInstance
	ctrlMu.Unlock()

	if err := ctrl.sendHardReset(handshakeCtx); err != nil {
		ctrl.Close()
		return nil, err
	}

	tlsConn := tls.Client(ctrl, &tls.Config{
		InsecureSkipVerify: true,
		ClientSessionCache: tlsSessionCache,
		MinVersion:         tls.VersionTLS10,
	})
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		ctrl.Close()
		return nil, err
	}

	var preMaster [48]byte
	var cRand1, cRand2 [32]byte
	_, _ = rand.Read(preMaster[:])
	_, _ = rand.Read(cRand1[:])
	_, _ = rand.Read(cRand2[:])

	writeStr := func(buf *bytes.Buffer, s string) {
		b := append([]byte(s), 0)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(b)))
		buf.Write(l[:])
		buf.Write(b)
	}

	cipherName, authName := cfg.cipherName, cfg.authName
	keyBits, hmacBytes := 128, 20
	if cipherName == "AES-256-CBC" {
		keyBits = 256
	}
	if authName == "SHA256" {
		hmacBytes = 32
	}
	protoOpt := "TCPv4_CLIENT"
	if useUDP {
		protoOpt = "UDPv4"
	}
	linkMTU := 1500 + 1 + hmacBytes + 16 + 4 + 1

	var kmBuf bytes.Buffer
	kmBuf.Write([]byte{0, 0, 0, 0, 2})
	kmBuf.Write(preMaster[:])
	kmBuf.Write(cRand1[:])
	kmBuf.Write(cRand2[:])
	optStr := fmt.Sprintf("V4,dev-type tun,link-mtu %d,tun-mtu 1500,proto %s,cipher %s,auth %s,keysize %d,key-method 2,tls-client", linkMTU, protoOpt, cipherName, authName, keyBits)
	writeStr(&kmBuf, optStr)
	writeStr(&kmBuf, "vpn")
	writeStr(&kmBuf, "vpn")
	writeStr(&kmBuf, "IV_VER=2.4.12\nIV_PLAT=win\nIV_NCP=2\nIV_CIPHERS=AES-128-GCM:AES-256-GCM:AES-128-CBC:AES-256-CBC\n")

	if _, err := tlsConn.Write(kmBuf.Bytes()); err != nil {
		ctrl.Close()
		return nil, err
	}

	var srvKMHdr [69]byte
	if _, err := io.ReadFull(tlsConn, srvKMHdr[:]); err != nil {
		ctrl.Close()
		return nil, err
	}
	sRand1, sRand2 := srvKMHdr[5:37], srvKMHdr[37:69]

	var optLenHdr [2]byte
	if _, err := io.ReadFull(tlsConn, optLenHdr[:]); err != nil {
		ctrl.Close()
		return nil, err
	}
	srvOptLen := int(binary.BigEndian.Uint16(optLenHdr[:]))
	var srvOptStr string
	if srvOptLen > 0 {
		if srvOptLen > 8192 {
			ctrl.Close()
			return nil, fmt.Errorf("opt len overflow")
		}
		optBytes := make([]byte, srvOptLen)
		if _, err := io.ReadFull(tlsConn, optBytes); err != nil {
			ctrl.Close()
			return nil, err
		}
		srvOptStr = strings.TrimRight(string(optBytes), "\x00")
	}

	for _, c := range []string{"AES-256-GCM", "AES-128-GCM", "AES-256-CBC", "AES-128-CBC"} {
		if strings.Contains(srvOptStr, c) {
			cipherName = c
			break
		}
	}
	if strings.Contains(srvOptStr, "SHA256") {
		authName = "SHA256"
	} else if strings.Contains(srvOptStr, "SHA1") {
		authName = "SHA1"
	}
	hasCompLZO := strings.Contains(srvOptStr, "comp-lzo") || strings.Contains(srvOptStr, "compress")

	var tlsWriteMu sync.Mutex
	sendPushReq := func() error {
		tlsWriteMu.Lock()
		defer tlsWriteMu.Unlock()
		_, wErr := tlsConn.Write([]byte("PUSH_REQUEST\x00"))
		return wErr
	}
	if err := sendPushReq(); err != nil {
		ctrl.Close()
		return nil, err
	}

	stopPushCh := make(chan struct{})
	var stopPushOnce sync.Once
	stopPush := func() { stopPushOnce.Do(func() { close(stopPushCh) }) }
	defer stopPush()

	go func() {
		ticker := time.NewTicker(1200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopPushCh:
				return
			case <-handshakeCtx.Done():
				return
			case <-ticker.C:
				_ = sendPushReq()
			}
		}
	}()

	var assignedIP []byte
	var pushDNS [4]byte
	var hasPushDNS bool
	var usePDataV2 bool
	var peerID uint32
	var pushAcc strings.Builder
	pushBuf := make([]byte, 2048)
	for attempts := 0; attempts < 30; attempts++ {
		n, err := tlsConn.Read(pushBuf)
		if err != nil {
			stopPush()
			ctrl.Close()
			return nil, err
		}
		pushAcc.Write(pushBuf[:n])
		reply := pushAcc.String()
		if strings.Contains(reply, "AUTH_FAILED") {
			stopPush()
			ctrl.Close()
			return nil, fmt.Errorf("AUTH_FAILED")
		}
		if idx := strings.Index(reply, "PUSH_REPLY"); idx != -1 {
			sub := reply[idx:]
			if strings.IndexByte(sub, 0) != -1 {
				cleanReply := strings.SplitN(sub, "\x00", 2)[0]
				for _, token := range strings.Split(cleanReply, ",") {
					parts := strings.Fields(strings.TrimSpace(token))
					if len(parts) == 0 {
						continue
					}
					switch parts[0] {
					case "ifconfig":
						if len(parts) >= 2 {
							if ip := net.ParseAddress(parts[1]).IP().To4(); len(ip) == 4 {
								assignedIP = ip
							}
						}
					case "dhcp-option":
						if len(parts) >= 3 && strings.EqualFold(parts[1], "DNS") && !hasPushDNS {
							if ip := net.ParseAddress(parts[2]).IP().To4(); len(ip) == 4 {
								copy(pushDNS[:], ip)
								hasPushDNS = true
							}
						}
					case "cipher":
						if len(parts) >= 2 {
							c := strings.ToUpper(parts[1])
							if c == "AES-128-GCM" || c == "AES-256-GCM" || c == "AES-128-CBC" || c == "AES-256-CBC" {
								cipherName = c
							}
						}
					case "peer-id":
						if len(parts) >= 2 {
							if pid, pErr := strconv.Atoi(parts[1]); pErr == nil && pid >= 0 {
								usePDataV2 = true
								peerID = uint32(pid) & 0x00FFFFFF
							}
						}
					case "comp-lzo", "compress":
						if len(parts) < 2 || (parts[1] != "no" && parts[1] != "stub-v2") {
							hasCompLZO = true
						}
					}
				}
				if len(assignedIP) == 4 {
					break
				}
			}
		}
	}
	stopPush()

	if len(assignedIP) != 4 {
		ctrl.Close()
		return nil, fmt.Errorf("no ip assigned")
	}

	ctrl.stopRetransmit()
	ctrl.lastRxNano.Store(time.Now().UnixNano())
	ctrl.handshakeDone.Store(true)

	seed1 := append(append([]byte{}, cRand1[:]...), sRand1...)
	masterSecret := openvpnPRF(preMaster[:], []byte("OpenVPN master secret"), seed1, 48)
	var seed2 []byte
	seed2 = append(seed2, cRand2[:]...)
	seed2 = append(seed2, sRand2...)
	seed2 = append(seed2, ctrl.localSID[:]...)
	seed2 = append(seed2, ctrl.remoteSID[:]...)
	keyBlock := openvpnPRF(masterSecret, []byte("OpenVPN key expansion"), seed2, 256)

	isAEAD := strings.HasSuffix(cipherName, "-GCM")
	keyLen := 16
	if strings.Contains(cipherName, "256") {
		keyLen = 32
	}
	sendCipherBlk, err := aes.NewCipher(keyBlock[0:keyLen])
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	recvCipherBlk, err := aes.NewCipher(keyBlock[128 : 128+keyLen])
	if err != nil {
		ctrl.Close()
		return nil, err
	}

	var sendAEAD, recvAEAD cipher.AEAD
	var sendImplicitIV, recvImplicitIV [8]byte
	if isAEAD {
		if sendAEAD, err = cipher.NewGCM(sendCipherBlk); err != nil {
			ctrl.Close()
			return nil, err
		}
		if recvAEAD, err = cipher.NewGCM(recvCipherBlk); err != nil {
			ctrl.Close()
			return nil, err
		}
		copy(sendImplicitIV[:], keyBlock[64:72])
		copy(recvImplicitIV[:], keyBlock[192:200])
	}

	newAuthHash := sha1.New
	hmacSize := 20
	if authName == "SHA256" {
		newAuthHash = sha256.New
		hmacSize = 32
	}
	hmacSendKey := append([]byte{}, keyBlock[64:64+hmacSize]...)
	hmacRecvKey := append([]byte{}, keyBlock[192:192+hmacSize]...)

	hmacSendPool := sync.Pool{New: func() any { return hmac.New(newAuthHash, hmacSendKey) }}
	hmacRecvPool := sync.Pool{New: func() any { return hmac.New(newAuthHash, hmacRecvKey) }}

	mtu, mss := uint32(1360), uint16(1320)
	if useUDP {
		mtu, mss = 1180, 1140
	}
	s, ep, err := newGVisorStack(mtu)
	if err != nil {
		ctrl.Close()
		return nil, err
	}

	sess := &sstpSession{s: s, rawConn: rawConn, dead: make(chan struct{})}
	if hasPushDNS {
		sess.dhcpDNS = pushDNS
		sess.hasDHCPDNS.Store(true)
	}

	var lastActiveNano atomic.Int64
	lastActiveNano.Store(time.Now().UnixNano())

	var deadOnce sync.Once
	sess.markDead = func() {
		deadOnce.Do(func() {
			close(sess.dead)
			unbindSlotSession(baseKey, slotKey, sess)
			sess.closeDoT()
			connCancel()
			ctrl.Close()
			s.Close()
		})
	}

	injectIPv4ZeroCopy := func(ipPkt []byte) {
		if (ipPkt[0] == 0xfa || ipPkt[0] == 0xfb) && len(ipPkt) > 1 {
			ipPkt = ipPkt[1:]
		}
		if len(ipPkt) >= 20 && (ipPkt[0]>>4) == 4 {
			totLen := int(binary.BigEndian.Uint16(ipPkt[2:4]))
			if totLen < 20 || totLen > len(ipPkt) {
				return
			}
			ipPkt = ipPkt[:totLen]
			lastActiveNano.Store(time.Now().UnixNano())
			clampIPv4TCPMSSInPlace(ipPkt, mss)
			pBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(ipPkt),
			})
			ep.InjectInbound(header.IPv4ProtocolNumber, pBuf)
			pBuf.DecRef()
		}
	}

	ctrl.cbMu.Lock()
	ctrl.onConnClosed = sess.markDead
	ctrl.onDataPacket = func(pkt []byte) {
		if len(pkt) < 6 {
			return
		}
		opcode := pkt[0] >> 3
		if isAEAD {
			hdrLen := 5
			var pktIDBytes []byte
			if opcode == 9 {
				if len(pkt) < 8+16+1 {
					return
				}
				hdrLen, pktIDBytes = 8, pkt[4:8]
			} else if opcode == 6 {
				if len(pkt) < 5+16+1 {
					return
				}
				hdrLen, pktIDBytes = 5, pkt[1:5]
			} else {
				return
			}
			ctLen := len(pkt) - hdrLen - 16
			if ctLen <= 0 {
				return
			}
			var nonce [12]byte
			copy(nonce[0:4], pktIDBytes)
			copy(nonce[4:12], recvImplicitIV[:])

			var tag [16]byte
			copy(tag[:], pkt[hdrLen:hdrLen+16])
			copy(pkt[hdrLen:hdrLen+ctLen], pkt[hdrLen+16:hdrLen+16+ctLen])
			copy(pkt[hdrLen+ctLen:hdrLen+ctLen+16], tag[:])

			if plain, decErr := recvAEAD.Open(pkt[hdrLen:hdrLen], nonce[:], pkt[hdrLen:hdrLen+ctLen+16], pkt[0:hdrLen]); decErr == nil && len(plain) > 0 {
				injectIPv4ZeroCopy(plain)
			}
			return
		}

		if opcode != 6 || len(pkt) < 1+hmacSize+16+16 {
			return
		}
		recvMAC, encBody := pkt[1:1+hmacSize], pkt[1+hmacSize:]
		h := hmacRecvPool.Get().(hash.Hash)
		h.Reset()
		h.Write(encBody)
		var macSum [32]byte
		computedMAC := h.Sum(macSum[:0])
		hmacRecvPool.Put(h)
		if !hmac.Equal(recvMAC, computedMAC) {
			return
		}
		iv, ct := encBody[:16], encBody[16:]
		if len(ct)%16 != 0 {
			return
		}
		cipher.NewCBCDecrypter(recvCipherBlk, iv).CryptBlocks(ct, ct)
		padLen := int(ct[len(ct)-1])
		if padLen < 1 || padLen > 16 || padLen > len(ct) {
			return
		}
		if plain := ct[:len(ct)-padLen]; len(plain) > 4 {
			injectIPv4ZeroCopy(plain[4:])
		}
	}
	ctrl.cbMu.Unlock()

	var dataPktID atomic.Uint32
	encodeEncryptedFrame := func(dst []byte, payload []byte, isIPPacket bool) int {
		if isIPPacket {
			lastActiveNano.Store(time.Now().UnixNano())
		}
		id := dataPktID.Add(1)
		lzoByte := 0
		if hasCompLZO {
			lzoByte = 1
		}
		if isAEAD {
			hdrLen := 5
			if usePDataV2 {
				hdrLen = 8
			}
			plainLen := lzoByte + len(payload)
			totalLen := hdrLen + 16 + plainLen
			if totalLen+16 > len(dst) {
				return 0
			}
			out := dst[:totalLen]
			if usePDataV2 {
				out[0] = (9 << 3)
				out[1], out[2], out[3] = byte(peerID>>16), byte(peerID>>8), byte(peerID)
				binary.BigEndian.PutUint32(out[4:8], id)
			} else {
				out[0] = (6 << 3)
				binary.BigEndian.PutUint32(out[1:5], id)
			}
			var nonce [12]byte
			binary.BigEndian.PutUint32(nonce[0:4], id)
			copy(nonce[4:12], sendImplicitIV[:])
			plainStart := hdrLen + 16
			if hasCompLZO {
				out[plainStart] = 0xfa
			}
			ipSlice := out[plainStart+lzoByte : totalLen]
			copy(ipSlice, payload)
			if isIPPacket {
				clampIPv4TCPMSSInPlace(ipSlice, mss)
			}
			sealed := sendAEAD.Seal(out[plainStart:plainStart], nonce[:], out[plainStart:totalLen], out[0:hdrLen])
			copy(out[hdrLen:hdrLen+16], sealed[plainLen:plainLen+16])
			return totalLen
		}

		rawPlainLen := 4 + lzoByte + len(payload)
		padLen := 16 - (rawPlainLen % 16)
		ctLen := rawPlainLen + padLen
		totalLen := 1 + hmacSize + 16 + ctLen
		if totalLen > len(dst) {
			return 0
		}
		out := dst[:totalLen]
		out[0] = (6 << 3)
		ivStart := 1 + hmacSize
		ctStart := ivStart + 16
		_, _ = rand.Read(out[ivStart:ctStart])
		plainSlice := out[ctStart : ctStart+ctLen]
		binary.BigEndian.PutUint32(plainSlice[0:4], id)
		if hasCompLZO {
			plainSlice[4] = 0xfa
		}
		ipSlice := plainSlice[4+lzoByte : rawPlainLen]
		copy(ipSlice, payload)
		if isIPPacket {
			clampIPv4TCPMSSInPlace(ipSlice, mss)
		}
		for i := rawPlainLen; i < ctLen; i++ {
			plainSlice[i] = byte(padLen)
		}
		cipher.NewCBCEncrypter(sendCipherBlk, out[ivStart:ctStart]).CryptBlocks(plainSlice, plainSlice)
		h := hmacSendPool.Get().(hash.Hash)
		h.Reset()
		h.Write(out[ivStart:totalLen])
		h.Sum(out[1:1])
		hmacSendPool.Put(h)
		return totalLen
	}

	sendEncryptedPayload := func(payload []byte, isIPPacket bool) error {
		bufPtr := ovpnBufPool.Get().(*[]byte)
		defer ovpnBufPool.Put(bufPtr)
		n := encodeEncryptedFrame(*bufPtr, payload, isIPPacket)
		if n <= 0 {
			return fmt.Errorf("encode ovpn frame failed")
		}
		return pktIO.WritePacket((*bufPtr)[:n])
	}

	if useUDP {
		go func() {
			defer sess.markDead()
			for {
				pkt := ep.ReadContext(bgCtx)
				if pkt == nil {
					return
				}
				v := pkt.ToView()
				wErr := sendEncryptedPayload(v.AsSlice(), true)
				v.Release()
				pkt.DecRef()
				if wErr != nil {
					return
				}
			}
		}()
	} else {
		highCh := make(chan *stack.PacketBuffer, 128)
		lowCh := make(chan *stack.PacketBuffer, 128)
		go func() {
			for {
				pkt := ep.ReadContext(bgCtx)
				if pkt == nil {
					close(highCh)
					close(lowCh)
					return
				}
				if pkt.Size() <= 420 {
					select {
					case highCh <- pkt:
					case <-sess.dead:
						pkt.DecRef()
						return
					}
				} else {
					select {
					case lowCh <- pkt:
					case <-sess.dead:
						pkt.DecRef()
						return
					}
				}
			}
		}()
		go func() {
			defer sess.markDead()
			defer func() {
				hCh, lCh := highCh, lowCh
				for hCh != nil || lCh != nil {
					select {
					case p, ok := <-hCh:
						if !ok || p == nil {
							hCh = nil
						} else {
							p.DecRef()
						}
					case p, ok := <-lCh:
						if !ok || p == nil {
							lCh = nil
						} else {
							p.DecRef()
						}
					default:
						return
					}
				}
			}()
			for {
				var firstPkt *stack.PacketBuffer
				var ok bool
				select {
				case firstPkt, ok = <-highCh:
				default:
					select {
					case firstPkt, ok = <-highCh:
					case firstPkt, ok = <-lowCh:
					case <-sess.dead:
						return
					}
				}
				if !ok || firstPkt == nil {
					return
				}
				batchPtr := ovpnBatchPool.Get().(*[]byte)
				batchBuf := *batchPtr
				offset := 0

				appendPkt := func(p *stack.PacketBuffer) {
					v := p.ToView()
					n := encodeEncryptedFrame(batchBuf[offset+2:], v.AsSlice(), true)
					v.Release()
					p.DecRef()
					if n > 0 {
						binary.BigEndian.PutUint16(batchBuf[offset:offset+2], uint16(n))
						offset += 2 + n
					}
				}

				appendPkt(firstPkt)
			drainLoop:
				for i := 0; i < 31 && offset < 48000; i++ {
					select {
					case hp, ok2 := <-highCh:
						if !ok2 || hp == nil {
							break drainLoop
						}
						appendPkt(hp)
					default:
						select {
						case hp, ok2 := <-highCh:
							if !ok2 || hp == nil {
								break drainLoop
							}
							appendPkt(hp)
						case lp, ok2 := <-lowCh:
							if !ok2 || lp == nil {
								break drainLoop
							}
							appendPkt(lp)
						default:
							break drainLoop
						}
					}
				}

				var wErr error
				if offset > 0 {
					wErr = pktIO.WriteRawStream(batchBuf[:offset])
				}
				ovpnBatchPool.Put(batchPtr)
				if wErr != nil {
					return
				}
			}
		}()
	}

	go func() {
		defer sess.markDead()
		ovpnPing := []byte{0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48}
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				now := time.Now().UnixNano()
				if now-ctrl.lastRxNano.Load() > int64(25*time.Second) || now-lastActiveNano.Load() > int64(600*time.Second) {
					return
				}
				if err := sendEncryptedPayload(ovpnPing, false); err != nil {
					return
				}
			}
		}
	}()

	localIP := tcpip.AddrFromSlice(assignedIP)
	_ = s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localIP, PrefixLen: 8},
	}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	handshakeSucceeded.Store(true)

	protoLabel := "OpenVPN-TCP"
	if useUDP {
		protoLabel = "OpenVPN-UDP"
	}
	vLabel := "P_DATA_V1"
	if usePDataV2 {
		vLabel = "P_DATA_V2"
	}
	errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate] 隧道就绪 (%s) | 协议: %s (%s/%s) | 端口: %d | IP: %s", slotKey, protoLabel, cipherName, vLabel, targetDest.Port, localIP.String()))

	slotBackoff.Delete(slotKey)
	bindSlotSession(baseKey, slotKey, sess)

	return sess, nil
}
"""
    with open(ovpn_file, "w", encoding="utf-8") as f:
        f.write(ovpn_src)

    print("  ✔ [VPNGate OpenVPN 严格协议引擎] 成功注入 (250ms UDP ARQ + 隧道优先 DNS + 动态 MTU/MSS)")

    if os.system("go mod tidy") != 0:
        raise RuntimeError("❌ go mod tidy 执行失败！")
    print("  ✔ [Go Mod] 已同步 gVisor 与全协议依赖树")

# =========================================================================
# 8. WARP / WireGuard 性能、稳定性与伪装综合补丁
#    (gVisor TCP 调优 + PR #7372 + 默认 15s KeepAlive + 统一 bind.go 增强套件)
# =========================================================================
def patch_warp_suite(
    enable_gvisor=True,
    enable_pr7372=True,
    enable_keepalive=True,
    enable_rebind=True,
    enable_junk=True,
    enable_udpbuf=True,
    enable_obfs=True,
):
    import os
    import re
    import stat
    import subprocess
    import urllib.request

    # 8.1 gVisor TCP 内核调优 (InitialCwnd=64 + Cubic beta=0.82)
    if enable_gvisor:
        r_gv = subprocess.run(
            ["go", "list", "-m", "-f", "{{.Dir}}", "gvisor.dev/gvisor"],
            capture_output=True,
            text=True,
        )
        gvisor_dir = r_gv.stdout.strip() if r_gv.returncode == 0 else ""
        gvisor_tcp_dir = os.path.join(gvisor_dir, "pkg", "tcpip", "transport", "tcp") if gvisor_dir else ""
        if gvisor_tcp_dir and os.path.exists(gvisor_tcp_dir):
            patched_cwnd = 0
            patched_cc = 0
            for fname in os.listdir(gvisor_tcp_dir):
                if not fname.endswith(".go"):
                    continue
                fpath = os.path.join(gvisor_tcp_dir, fname)
                try:
                    os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
                except Exception:
                    pass
                with open(fpath, "r", encoding="utf-8") as f:
                    tc_code = f.read()
                orig_tc = tc_code

                tc_code, n1 = re.subn(r"\bInitialCwnd\s*=\s*\d+\b", "InitialCwnd = 64", tc_code)
                patched_cwnd += n1

                if fname == "cubic.go":
                    tc_code, n2 = re.subn(r"(\bbeta\s*[:=]\s*)0\.\d+\b", r"\g<1>0.82", tc_code)
                    patched_cc += n2

                if tc_code != orig_tc:
                    with open(fpath, "w", encoding="utf-8", newline="\n") as f:
                        f.write(tc_code)
            print(f"  ✔ [WARP/gVisor] InitialCwnd=64 ({patched_cwnd} 处)，Cubic beta=0.82 ({patched_cc} 处)")
        else:
            print("  ⚠ [WARP/gVisor] 未找到 gVisor 源码目录，跳过 TCP 调优")

   # 8.2 合入上游 PR #7372 (Fix noise after udphop，优先走 GitHub API + 自动重试)
    if enable_pr7372 and os.path.exists("transport/internet/finalmask/udphop"):
        import time

        pr_file = "_pr7372_noise_udphop.patch"
        gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
        sources = [
            (
                "https://api.github.com/repos/XTLS/Xray-core/pulls/7372",
                {
                    "User-Agent": "xray-patch/1.0",
                    "Accept": "application/vnd.github.v3.patch",
                    **({"Authorization": f"Bearer {gh_token}"} if gh_token else {}),
                },
            ),
            (
                "https://github.com/XTLS/Xray-core/pull/7372.patch",
                {"User-Agent": "xray-patch/1.0"},
            ),
        ]

        downloaded = False
        last_err = ""
        for attempt in range(1, 4):
            for url, headers in sources:
                try:
                    req = urllib.request.Request(url, headers=headers)
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        data = resp.read()
                    if data and b"diff --git" in data:
                        with open(pr_file, "wb") as pf:
                            pf.write(data)
                        downloaded = True
                        break
                except Exception as e:
                    last_err = f"{url} -> {e}"
            if downloaded:
                break
            time.sleep(attempt * 3)

        if not downloaded:
            print(f"  ⚠ [WARP/Finalmask] 下载 PR #7372 失败，跳过此项继续编译: {last_err}")
        else:
            try:
                rev = subprocess.run(
                    ["git", "apply", "--reverse", "--check", "--ignore-whitespace", pr_file],
                    capture_output=True,
                    text=True,
                )
                if rev.returncode == 0:
                    print("  ✔ [WARP/Finalmask] PR #7372 已合入 (幂等跳过)")
                else:
                    chk = subprocess.run(
                        ["git", "apply", "--check", "--ignore-whitespace", pr_file],
                        capture_output=True,
                        text=True,
                    )
                    cmd = (
                        ["git", "apply", "--ignore-whitespace", pr_file]
                        if chk.returncode == 0
                        else ["git", "apply", "--3way", "--ignore-whitespace", pr_file]
                    )
                    res = subprocess.run(cmd, capture_output=True, text=True)
                    if res.returncode != 0:
                        raise RuntimeError(f"❌ 应用 PR #7372 补丁失败:\n{res.stderr.strip()}")
                    print("  ✔ [WARP/Finalmask] PR #7372 补丁合入成功")
            finally:
                if os.path.exists(pr_file):
                    os.remove(pr_file)
    wg_dir = "proxy/wireguard"
    if not os.path.exists(wg_dir):
        return

    # 8.3 原生 WireGuard 节点默认注入 25s KeepAlive (降低闲置 32B 小包密度，同时稳住宽带 NAT 映射)
    if enable_keepalive:
        patched_ka = False
        ka_pattern = re.compile(
            r'([ \t]*)if\s+([a-zA-Z0-9_.]+)\.KeepAlive\s*!=\s*""\s*\{[ \t]*\r?\n'
            r'([ \t]*)([a-zA-Z0-9_.]+)\.WriteString\("persistent_keepalive_interval="\s*\+\s*\2\.KeepAlive\s*\+\s*"\\n"\)[ \t]*\r?\n'
            r'\1\}'
        )
        ka_repl = (
            r'\1if \2.KeepAlive != "" && \2.KeepAlive != "0" {\n'
            r'\3\4.WriteString("persistent_keepalive_interval=" + \2.KeepAlive + "\\n")\n'
            r'\1} else {\n'
            r'\3\4.WriteString("persistent_keepalive_interval=25\\n") // [WG-KEEPALIVE]\n'
            r'\1}'
        )
        for fname in os.listdir(wg_dir):
            if not fname.endswith(".go"):
                continue
            fpath = os.path.join(wg_dir, fname)
            with open(fpath, "r", encoding="utf-8") as f:
                wg_code = f.read()
            if "[WG-KEEPALIVE]" in wg_code:
                patched_ka = True
                print(f"  ✔ [WARP/KeepAlive] {fpath} 已包含补丁 (幂等跳过)")
                continue
            new_code, n_ka = ka_pattern.subn(ka_repl, wg_code)
            if n_ka > 0:
                with open(fpath, "w", encoding="utf-8", newline="\n") as f:
                    f.write(new_code)
                patched_ka = True
                print(f"  ✔ [WARP/KeepAlive] 已在 {fpath} 注入默认 25s KeepAlive")
        if not patched_ka:
            print("  ⚠ [WARP/KeepAlive] 未匹配到 KeepAlive 拼接逻辑，请检查 proxy/wireguard 源码")

    # 8.4 统一 WireGuard bind.go 增强套件 ([WG-BIND-SUITE])
    #     配置：固定目标端口 + 被动断线换口自愈 + 15-30m Rekey同步漫游
    #          + 2x标准QUIC前导包 + 60-120s活跃期QUIC短包 + 0-3s心跳微抖动 + 4MB UDP缓冲
    if any((enable_rebind, enable_junk, enable_udpbuf, enable_obfs)):
        bind_path = os.path.join(wg_dir, "bind.go")
        if os.path.exists(bind_path):
            with open(bind_path, "r", encoding="utf-8") as f:
                bind_code = f.read()

            if "[WG-BIND-SUITE]" in bind_code:
                print(f"  ✔ [WARP/BindSuite] {bind_path} 已包含统一补丁 (幂等跳过)")
            else:
                if any(m in bind_code for m in ("[WG-REBIND]", "[WG-JUNK]", "tuneWGUDPBuf", "[WG-OBFS]")):
                    raise RuntimeError(
                        f"❌ {bind_path} 含有旧版零散补丁，请先执行 `git checkout -- {bind_path}` 还原后再运行 patch.py"
                    )

                for imp in ['\tcrand "crypto/rand"', '\tmrand "math/rand/v2"', '\t"time"']:
                    pkg = imp.split('"')[1]
                    if f'"{pkg}"' not in bind_code:
                        bind_code = bind_code.replace("import (\n", "import (\n" + imp + "\n", 1)

                replacements = [
                    (
                        "\tnet.PacketConn\n\tcloseCh chan struct{}\n\tmu      sync.Mutex\n}",
                        "\tnet.PacketConn\n"
                        "\tcloseCh        chan struct{}\n"
                        "\tmu             sync.Mutex\n"
                        "\thsStreak       int\n"
                        "\trebinding      bool\n"
                        "\tlastRebind     time.Time\n"
                        "\tlastNoiseAt    time.Time\n"
                        "\tnextNoiseDelay time.Duration\n"
                        "\tlastRoamAt     time.Time\n"
                        "\tnextRoamDelay  time.Duration\n"
                        "}",
                    ),
                    (
                        '''\tb.PacketConn = c
\tch := make(chan struct{})
\tb.closeCh = ch

\treturn []conn.ReceiveFunc{
\t\tfunc(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
\t\t\tfor {
\t\t\t\tn, addr, err := c.ReadFrom(bufs[0])
\t\t\t\tif err != nil {
\t\t\t\t\tif goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
\t\t\t\t\t\tselect {
\t\t\t\t\t\tcase <-ch:
\t\t\t\t\t\tdefault:
\t\t\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "unexpected closed")
\t\t\t\t\t\t\tif b.downFunc != nil {
\t\t\t\t\t\t\t\tgo func() {
\t\t\t\t\t\t\t\t\tcommon.Must(b.downFunc())
\t\t\t\t\t\t\t\t}()
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t\treturn 0, net.ErrClosed
\t\t\t\t\t}
\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "bind recv err")
\t\t\t\t\tcontinue
\t\t\t\t}
\t\t\t\tif n > 3 {''',
                        '''\ttuneWGUDPBuf(c)
\tb.PacketConn = c
\tch := make(chan struct{})
\tb.closeCh = ch
\tb.hsStreak = 0
\tb.rebinding = false
\tb.lastRebind = time.Time{}
\tb.lastNoiseAt = time.Time{}
\tb.nextNoiseDelay = 0
\tb.lastRoamAt = time.Time{}
\tb.nextRoamDelay = 0

\treturn []conn.ReceiveFunc{
\t\tfunc(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
\t\t\tfor {
\t\t\t\tb.mu.Lock()
\t\t\t\tcur := b.PacketConn
\t\t\t\tb.mu.Unlock()
\t\t\t\tif cur == nil {
\t\t\t\t\treturn 0, net.ErrClosed
\t\t\t\t}
\t\t\t\tn, addr, err := cur.ReadFrom(bufs[0])
\t\t\t\tif err != nil {
\t\t\t\t\tb.mu.Lock()
\t\t\t\t\tswapped := b.PacketConn != nil && b.PacketConn != cur
\t\t\t\t\tb.mu.Unlock()
\t\t\t\t\tif swapped {
\t\t\t\t\t\tcontinue
\t\t\t\t\t}
\t\t\t\t\tif goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
\t\t\t\t\t\tselect {
\t\t\t\t\t\tcase <-ch:
\t\t\t\t\t\tdefault:
\t\t\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "unexpected closed")
\t\t\t\t\t\t\tif b.downFunc != nil {
\t\t\t\t\t\t\t\tgo func() {
\t\t\t\t\t\t\t\t\tcommon.Must(b.downFunc())
\t\t\t\t\t\t\t\t}()
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t\treturn 0, net.ErrClosed
\t\t\t\t\t}
\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "bind recv err")
\t\t\t\t\tcontinue
\t\t\t\t}
\t\t\t\tb.mu.Lock()
\t\t\t\tb.hsStreak = 0
\t\t\t\tb.mu.Unlock()
\t\t\t\tif n > 3 {''',
                    ),
                    (
                        '''func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) (err error) {
\tb.mu.Lock()
\tc := b.PacketConn
\tb.mu.Unlock()

\tif c == nil {''',
                        '''func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) (err error) {
\t// [WG-BIND-SUITE]
\tb.mu.Lock()
\tc := b.PacketConn
\tneedRebind := false
\tnotifyRoam := false
\trebindReason := ""
\tisHandshake := len(bufs) > 0 && len(bufs[0]) == 148 && bufs[0][0] == 1
\tif c != nil && isHandshake && !b.rebinding {
\t\tnow := time.Now()
\t\tb.hsStreak++
\t\tif wgEnableRebind && b.hsStreak >= 2 && now.Sub(b.lastRebind) >= 25*time.Second {
\t\t\tneedRebind = true
\t\t\tnotifyRoam = false
\t\t\trebindReason = "[WG-REBIND] handshake recovery, switched to new local UDP port"
\t\t\tb.hsStreak = 1
\t\t\tb.rebinding = true
\t\t\tb.lastRebind = now
\t\t\tb.lastRoamAt = now
\t\t} else if wgEnableObfs {
\t\t\tif b.nextRoamDelay == 0 {
\t\t\t\tb.lastRoamAt = now
\t\t\t\tb.nextRoamDelay = time.Duration(480+mrand.IntN(421)) * time.Second
\t\t\t} else if now.Sub(b.lastRoamAt) >= b.nextRoamDelay && now.Sub(b.lastRebind) >= 60*time.Second {
\t\t\t\tneedRebind = true
\t\t\t\tnotifyRoam = true
\t\t\t\trebindReason = "[WG-ROAM] rekey-synced port roaming completed"
\t\t\t\tb.rebinding = true
\t\t\t\tb.lastRebind = now
\t\t\t\tb.lastRoamAt = now
\t\t\t\tb.nextRoamDelay = time.Duration(480+mrand.IntN(421)) * time.Second
\t\t\t}
\t\t}
\t}
\tctx := b.ctx
\tb.mu.Unlock()

\tif needRebind {
\t\tif newConn, rerr := b.swapLocalUDP(ctx, rebindReason, notifyRoam); rerr == nil && newConn != nil {
\t\t\tc = newConn
\t\t}
\t}
\tif wgEnableJunk && c != nil && isHandshake {
\t\tsendWGHandshakeJunk(c, ep)
\t}

\tif c == nil {''',
                    ),
                ]

                for idx, (old, new) in enumerate(replacements, 1):
                    if old not in bind_code:
                        raise RuntimeError(f"❌ [WARP/BindSuite] 第 {idx} 处锚点未匹配，请检查 {bind_path}")
                    bind_code = bind_code.replace(old, new, 1)

                # 将 Send 内部（reserved 写入之后）的 c.WriteTo(...) 替换为 b.writeWGPacket(...)
                send_start = bind_code.find("func (b *bind) Send(")
                next_func = bind_code.find("\nfunc ", send_start + 1)
                send_end = len(bind_code) if next_func == -1 else next_func
                send_body = bind_code[send_start:send_end]
                if "c.WriteTo(" not in send_body:
                    raise RuntimeError(f"❌ [WARP/BindSuite] 未在 {bind_path} 的 Send 函数中找到 c.WriteTo 调用")
                send_body = send_body.replace("c.WriteTo(", "b.writeWGPacket(c, ", 1)
                bind_code = bind_code[:send_start] + send_body + bind_code[send_end:]

                go_bool = lambda v: "true" if v else "false"
                bind_helpers = '''

const (
\twgEnableRebind = __REBIND__
\twgEnableJunk   = __JUNK__
\twgEnableUDPBuf = __UDPBUF__
\twgEnableObfs   = __OBFS__
)

func tuneWGUDPBuf(c net.PacketConn) {
\tif !wgEnableUDPBuf || c == nil {
\t\treturn
\t}
\ttype bufSetter interface {
\t\tSetReadBuffer(int) error
\t\tSetWriteBuffer(int) error
\t}
\tif s, ok := c.(bufSetter); ok {
\t\t_ = s.SetReadBuffer(4 * 1024 * 1024)
\t\t_ = s.SetWriteBuffer(4 * 1024 * 1024)
\t}
}

func buildQUICInitialPacket() []byte {
\tsize := 1200 + mrand.IntN(51)
\tpkt := make([]byte, size)
\t_, _ = crand.Read(pkt)
\tpkt[0] = 0xc0 | byte(mrand.IntN(4))
\tpkt[1], pkt[2], pkt[3], pkt[4] = 0x00, 0x00, 0x00, 0x01
\tpkt[5] = 0x08
\tpkt[14] = 0x08
\tpkt[23] = 0x00
\treturn pkt
}

func buildQUICShortPacket() []byte {
\tsize := 48 + mrand.IntN(49)
\tpkt := make([]byte, size)
\t_, _ = crand.Read(pkt)
\tpkt[0] = 0x40 | byte(mrand.IntN(32))
\treturn pkt
}

func sendWGHandshakeJunk(c net.PacketConn, ep conn.Endpoint) {
\tif c == nil || ep == nil {
\t\treturn
\t}
\taddr, err := net.ResolveUDPAddr("udp", ep.DstToString())
\tif err != nil {
\t\treturn
\t}
\tfor range 2 {
\t\t_, _ = c.WriteTo(buildQUICInitialPacket(), addr)
\t\ttime.Sleep(time.Duration(15+mrand.IntN(16)) * time.Millisecond)
\t}
\terrors.LogDebug(context.Background(), "[WG-JUNK] sent 2 QUIC Initial cover packets before handshake")
}

func (b *bind) swapLocalUDP(ctx context.Context, logMsg string, notifyRoam bool) (net.PacketConn, error) {
\trebindCtx := context.Background()
\tif ctx != nil {
\t\trebindCtx = context.WithoutCancel(ctx)
\t}
\tnewConn, rerr := b.listenFunc(rebindCtx)
\tb.mu.Lock()
\tb.rebinding = false
\tif rerr == nil && b.PacketConn != nil {
\t\toldConn := b.PacketConn
\t\ttuneWGUDPBuf(newConn)
\t\tb.PacketConn = newConn
\t\tb.lastRebind = time.Now()
\t\tb.mu.Unlock()
\t\t// 软切换：立即唤醒收包循环切到新端口，旧端口延迟 5 秒再关闭，避免在途尾包触发 ICMP 不可达
\t\t_ = oldConn.SetReadDeadline(time.Now())
\t\tgo func(oc net.PacketConn) {
\t\t\ttime.Sleep(5 * time.Second)
\t\t\t_ = oc.Close()
\t\t}(oldConn)
\t\tif notifyRoam {
\t\t\terrors.WGRoamGen.Add(1)
\t\t}
\t\terrors.LogWarning(context.Background(), logMsg)
\t\treturn newConn, nil
\t}
\tb.mu.Unlock()
\tif newConn != nil {
\t\t_ = newConn.Close()
\t}
\tif rerr != nil {
\t\terrors.LogWarningInner(context.Background(), rerr, "[WG-REBIND] rebind failed")
\t}
\treturn nil, rerr
}

func (b *bind) writeWGPacket(c net.PacketConn, p []byte, addr net.Addr) (int, error) {
\tif wgEnableObfs && len(p) > 0 && p[0] == 4 {
\t\t// 32 字节心跳包做 0-3s 微抖动；但刚换完端口的 5 秒内 0 延迟直发，确保新会话秒确认
\t\tif len(p) == 32 {
\t\t\tb.mu.Lock()
\t\t\trecentRebind := !b.lastRebind.IsZero() && time.Since(b.lastRebind) < 5*time.Second
\t\t\tb.mu.Unlock()
\t\t\tif !recentRebind {
\t\t\t\tpktCopy := make([]byte, len(p))
\t\t\t\tcopy(pktCopy, p)
\t\t\t\tjitter := time.Duration(mrand.IntN(3001)) * time.Millisecond
\t\t\t\tgo func(data []byte, d time.Duration, dst net.Addr) {
\t\t\t\t\ttime.Sleep(d)
\t\t\t\t\tb.mu.Lock()
\t\t\t\t\tcur := b.PacketConn
\t\t\t\t\tb.mu.Unlock()
\t\t\t\t\tif cur != nil {
\t\t\t\t\t\t_, _ = cur.WriteTo(data, dst)
\t\t\t\t\t}
\t\t\t\t}(pktCopy, jitter, addr)
\t\t\t\treturn len(p), nil
\t\t\t}
\t\t}
\t\t// 仅在活跃数据包传输时，按 60-120s 间隔附带 1 个 QUIC 短包
\t\tb.maybeSendWGNoise(addr)
\t}
\treturn c.WriteTo(p, addr)
}

func (b *bind) maybeSendWGNoise(addr net.Addr) {
\tnow := time.Now()
\tb.mu.Lock()
\tif b.nextNoiseDelay == 0 {
\t\tb.lastNoiseAt = now
\t\tb.nextNoiseDelay = time.Duration(60+mrand.IntN(61)) * time.Second
\t\tb.mu.Unlock()
\t\treturn
\t}
\tif now.Sub(b.lastNoiseAt) < b.nextNoiseDelay {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tb.lastNoiseAt = now
\tb.nextNoiseDelay = time.Duration(60+mrand.IntN(61)) * time.Second
\tc := b.PacketConn
\tb.mu.Unlock()

\tgo func(pc net.PacketConn, dst net.Addr) {
\t\tif pc != nil && dst != nil {
\t\t\t_, _ = pc.WriteTo(buildQUICShortPacket(), dst)
\t\t}
\t}(c, addr)
}
'''
                bind_helpers = (
                    bind_helpers.replace("__REBIND__", go_bool(enable_rebind))
                    .replace("__JUNK__", go_bool(enable_junk))
                    .replace("__UDPBUF__", go_bool(enable_udpbuf))
                    .replace("__OBFS__", go_bool(enable_obfs))
                )
                bind_code += bind_helpers
                with open(bind_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(bind_code)
                print(
                    f"  ✔ [WARP/BindSuite] 已在 {bind_path} 注入统一增强套件 "
                    "(Rebind/15-30mRekeyRoam/2xQUICInit/60-120sQUICShort/0-3sJitter/4MBBuf)"
                )
    # 8.5 缩短 wireguard-go 断流探测超时 (15s -> 6s)，抢在 VPNGate 超时前完成同端口二次握手自愈
    if enable_rebind or enable_obfs:
        import shutil
        import subprocess

        wg_local_dir = "_wg_patched"
        timers_path = os.path.join(wg_local_dir, "device", "timers.go")
        if not os.path.exists(timers_path):
            subprocess.run(["go", "mod", "download", "golang.zx2c4.com/wireguard"], check=True)
            wg_mod_dir = subprocess.check_output(
                ["go", "list", "-m", "-f", "{{.Dir}}", "golang.zx2c4.com/wireguard"],
                text=True,
            ).strip()
            if os.path.exists(wg_local_dir):
                shutil.rmtree(wg_local_dir)
            shutil.copytree(wg_mod_dir, wg_local_dir)
            for root, _, files in os.walk(wg_local_dir):
                os.chmod(root, 0o755)
                for fn in files:
                    os.chmod(os.path.join(root, fn), 0o644)

        with open(timers_path, "r", encoding="utf-8") as f:
            timers_code = f.read()

        if "[WG-FAST-HEAL]" in timers_code:
            print(f"  ✔ [WARP/FastHeal] {timers_path} 已包含补丁 (幂等跳过)")
        else:
            nh_pattern = re.compile(
                r'peer\.timers\.newHandshake\.Mod\(\s*KeepaliveTimeout\s*\+\s*RekeyTimeout'
            )
            new_timers, n_nh = nh_pattern.subn(
                'peer.timers.newHandshake.Mod(10*time.Second /* [WG-FAST-HEAL] */',
                timers_code,
                count=1,
            )
            if n_nh == 0:
                raise RuntimeError(f"❌ [WARP/FastHeal] 未在 {timers_path} 匹配到 newHandshake 定时器")
            with open(timers_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(new_timers)
            print(f"  ✔ [WARP/FastHeal] 已将 {timers_path} 断流重握超时从 15s 缩短至 10s")

        with open("go.mod", "r", encoding="utf-8") as f:
            gomod = f.read()
        replace_line = "replace golang.zx2c4.com/wireguard => ./_wg_patched"
        if replace_line not in gomod:
            with open("go.mod", "a", encoding="utf-8", newline="\n") as f:
                f.write("\n" + replace_line + "\n")
            print("  ✔ [WARP/FastHeal] 已在 go.mod 写入本地 wireguard-go replace 映射")

patch_warp_suite(
    enable_gvisor=True,
    enable_pr7372=True,
    enable_keepalive=True,
    enable_rebind=True,
    enable_junk=True,
    enable_udpbuf=True,
    enable_obfs=True,
)

print("🎉 Xray 核心所有定制补丁注入完成！请执行编译即可。")
