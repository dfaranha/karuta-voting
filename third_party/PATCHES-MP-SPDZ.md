# Changes to MP-SPDZ

The submodule `third_party/MP-SPDZ` is branch `karuta-voting` of dfaranha/MP-SPDZ, a fork of data61/MP-SPDZ: three commits on v0.4.4 (113c4e4): one for M1, one for M2–M4 and one for M5. Changes are marked `karuta-voting M<n>` in the code.

Its own submodules are not all needed: `libSPDZ.so` and `malicious-shamir-party.x` build with `deps/SimpleOT`, `deps/SimplestOT_C`, `deps/simde`, `deps/sse2neon` and `deps/secure-join` (see the README); `deps/libOTe*` and `Programs/Circuits` are not used.

## M1: repeated sacrifice checks in small fields

**File:** `Protocols/MaliciousRepPrep.hpp`

**The problem:** malicious honest-majority Shamir (`MaliciousShamirShare`) checks its preprocessed triples, squares and bits by sacrifice: one random challenge t per batch, which a cheating party survives with probability 1/|F|. The trustees compute modulo the BGV modulus. In the paper's drafts of 2026-10-21 and 2026-10-24 that was q = 2^37 − 571 and 2^38 − 315, so 1/|F| ≈ 2^−38, below MP-SPDZ's default statistical security of 40 bits. The current q = 2^41 − 859 is above it.
- **Triples:** upstream rejects the field in `check_field_size`, which throws `field_too_small` at the first multiplication.
- **Squares and bits:** upstream runs one repetition without checking, so random bits would silently get only log₂ q-bit soundness.

**The fix:** `sacrifice_repetitions<F>()` = ⌈security / log₂|F|⌉: 2 at the earlier 37- and 38-bit moduli, 1 at the current 41-bit one, where the patch changes nothing. Each repetition uses fresh check material and a fresh challenge:
- **Triples:** a fresh (a′_r, c′_r = a′_r·b) per repetition. Reusing a′ under two challenges would reveal a.
- **Squares and bits:** fresh (f_r, h_r) per repetition.

The soundness error is then 2^−76 per batch at the 38-bit q (2^−74 at the 37-bit one), and 2^−41 at the current q. The cost is one extra set of check material per repetition: 2 auxiliary products per triple instead of 1.

The rest of MP-SPDZ's malicious Shamir is unchanged. An opening checks that 2t + 1 shares are consistent, so there is no field-size issue there, and any inconsistency aborts.

## M2: rounds with a deadline

**Files:**
- `Tools/WaitQueue.h`: `pop_until`;
- `Networking/Receiver.{h,cpp}`, `Networking/Sender.{h,cpp}`: `wait_until`;
- `Networking/CryptoPlayer.{h,cpp}`: `send_receive_live`.

**The problem:** a receive waits forever on a peer that stays connected but sends nothing. Guaranteed output delivery against such a peer needs a deadline per round.

**The fix:**
- `send_receive_live` exchanges with the peers still marked live, waiting until a deadline.
- A peer whose send or receive is not done by then, or whose connection failed, is marked dead.
- Its request stays pending in the communication thread, so the caller must never free or reuse that peer's two buffers. `src/mpc/robust.hpp` allocates them on the heap and leaks them.
- Nothing else changes; the existing calls behave as before.

## M3: connection setup with a deadline

**Files:**
- `Networking/sockets.{h,cpp}`: `try_client_socket`, a single non-blocking connection attempt with a timeout;
- `Networking/ServerSocket.{h,cpp}`: `get_connection_socket` with a deadline, returning −1 rather than ending the process;
- `Networking/Player.{h,cpp}`: `PlainPlayer::setup_timeout` and `setup_sockets_tolerant`; the destructor skips sockets of −1;
- `Networking/CryptoPlayer.{h,cpp}`: `absent`/`is_absent`;
- `Networking/ssl_sockets.h`: `ssl_socket::tolerant`.

**The problem:** connection setup waits for every peer. A party that never shows up blocks everyone, and failed connections and handshakes end the process.

**The fix, when `PlainPlayer::setup_timeout` > 0** (only the robust backend sets it; otherwise the code is upstream's):
- each party retries all missing outgoing connections in rounds of short attempts, and waits for the incoming ones, all until one shared deadline, so an absent peer delays no one past it;
- a peer missing at the deadline gets socket −1;
- `CryptoPlayer` starts no TLS session and no communication threads for it, and treats a failed handshake the same way.

The trustees then use a static address list instead of MP-SPDZ's coordination server, which would make party 0 indispensable at setup.

## M4: fixed socket buffers

**Files:** `Networking/sockets.{h,cpp}` (`set_socket_buffers`, called in `set_up_client_socket` and `try_client_socket`), `Networking/ServerSocket.cpp` (on the listening socket, so accepted sockets inherit it).

**The problem:** with the kernel's buffer autotuning, TLS over sockets with `TCP_NODELAY` reached only about 64–250 KB per round trip under a 50 ms round trip (netem on loopback). A round with 4.5 MB per peer took 0.9–1.8 s, against about 0.1 s for plain TCP on the same path. There were no losses or retransmissions. The same transfer with Python's `ssl` module behaved the same way, so the cause is not MP-SPDZ's code but TLS's many small writes meeting the autotuned window.

**The fix:** `KARUTA_SOCKBUF=<bytes>` sets `SO_SNDBUF` and `SO_RCVBUF` before connecting or listening, so the window scale is negotiated for them; the kernel caps them at `net.core.{w,r}mem_max`. Without the variable, the code is upstream's. The trustees set 4 MB unless the variable is already set (`KARUTA_SOCKBUF=0` keeps autotuning). Under 50 ms round trips, a 4.5 MB round then takes about 0.1 s, conversion pairs take 0.2 s per ballot instead of 0.73 s, and decryption takes 2.7 s per ballot instead of 3.8 s. On localhost it makes no difference.

## M5: a cap on received messages

**Files:** `Tools/octetStream.h` (`octetStream::max_receive`, checked in `Receive`).

**The problem:** `Receive` reads the 8-byte length the peer announces and allocates that much before reading the body. A corrupt peer can therefore make an honest party allocate gigabytes, and the robust backend's broadcast would relay them to every other party. Only lengths that cannot be allocated at all failed, with `bad_alloc`.

**The fix:** `max_receive` (default `SIZE_MAX`, so the code is upstream's unless it is set) bounds the announced length; a longer one throws before anything is allocated. Thrown in the receiving thread, it fails that connection, which the robust backend treats as a silent peer. The robust backend sets the bound per round: by default the largest message the party itself sends in that round, since every round is symmetric, and explicit bounds for the asymmetric ones (a broadcast's relay, published shares). It adds 64 bytes of slack. `KARUTA_CHEAT=<party>:long`, one of the GOD tests, pads every message by 1 MB from round 50 on.

## Which backend uses which patch

M1 matters only for the security-with-abort backend (`KARUTA_MPC=abort`). The default backend with guaranteed output delivery (`src/mpc/robust.hpp`) does not use MP-SPDZ's protocols: it needs robustness in the preprocessing, not only in the openings. It uses MP-SPDZ's TLS networking, with M2's deadline-bounded exchange, M3's tolerant setup, M4's socket buffers and M5's cap on received messages, and its field type.
