# Third-party notices

Viaduct itself is MIT-licensed (see `LICENSE`). This file records the
third-party components that are compiled into, adapted into, or distributed
alongside it.

## Android DNS resolver — Tailscale

`internal/androiddns` is adapted from Tailscale's Android DNS implementation
(the `dnsproxyd` client and the Android 9 `getaddrinfo` fallback) as of
Tailscale v1.106.6. It was modified for Viaduct: package layout, install
policy (`netd` preferred, Termux `$PREFIX/etc/resolv.conf` fallback), error
handling and tests.

Source: <https://github.com/tailscale/tailscale>

The original license is reproduced in `internal/androiddns/LICENSE` and below.

```text
BSD 3-Clause License

Copyright (c) 2020 Tailscale Inc & contributors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## golang.org/x/net

Viaduct imports `golang.org/x/net/dns/dnsmessage` v0.48.0 (BSD 3-Clause
License, Copyright 2009 The Go Authors) to encode and decode DNS messages for
the `dnsproxyd` protocol.

Source: <https://pkg.go.dev/golang.org/x/net/dns/dnsmessage>
License: <https://go.googlesource.com/net/+/refs/tags/v0.48.0/LICENSE>

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## zrok2 (distributed separately to nodes)

The node wizard downloads `zrok2` binaries from the zrok project
(<https://github.com/openziti/zrok>), which is Apache-2.0 licensed. The
production `zrok2-*` binaries are built from the pinned zrok source under
`run\zrok-build` (with the Viaduct Android resolver hook) and are not part of
the MIT-licensed Viaduct source tree. The upstream `LICENSE` and `NOTICE` are
in that source tree.

## xjasonlyu/tun2socks/v2 (Windows TUN front end)

The optional `viaduct tun` role embeds tun2socks v2.6.0 to run a gVisor
netstack behind a Wintun adapter. It is MIT-licensed.

Source: <https://github.com/xjasonlyu/tun2socks>

```text
MIT License

Copyright (c) 2019 Jason Lyu

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## golang.zx2c4.com/wireguard (Windows TUN front end)

The Windows TUN device is created through wireguard-go's `tun` package
(MIT-licensed).

Source: <https://git.zx2c4.com/wireguard-go>

```text
Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## gvisor.dev/gvisor (Windows TUN front end)

The userspace TCP/IP stack behind tun2socks is gVisor, Apache-2.0 licensed.
The full license text is at <https://github.com/google/gvisor/blob/master/LICENSE>
and is also present in the Go module cache/`go.sum` source for the pinned
version.

## Wintun (prebuilt signed DLL, distributed alongside)

`wintun.dll` is not part of this repository. `scripts/fetch-wintun.ps1`
downloads the official signed binary from <https://www.wintun.net/> and places
it (with its license, `wintun-LICENSE.txt`) next to the Viaduct executable.
Viaduct uses the DLL only through the Wintun C API, as permitted by the
"Prebuilt Binaries License". Wintun is Copyright (C) WireGuard LLC. The Go
binding `golang.zx2c4.com/wintun` is MIT-licensed, Copyright (C) WireGuard
LLC, and carries the same permission notice as `wireguard-go` above.
