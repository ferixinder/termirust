# Where the protocol comes from

Mosh is licensed under the GPL, so its source code, its `.proto` files and its tests were
not read, and neither was any other GPL, LGPL or MPL code. This crate is written from the
sources below. No code was copied from any of them. Keep it that way, and add a source here
when a change needs another one.

| Source | License | Used for |
| --- | --- | --- |
| [Mosh paper](https://mosh.org/mosh-paper-draft.pdf), Winstein and Balakrishnan, 2012 | Published paper | Synchronization, timers, round trip time, roaming, datagram layout |
| [RFC 7253](https://www.rfc-editor.org/rfc/rfc7253) and [RFC 6298](https://www.rfc-editor.org/rfc/rfc6298) | IETF documents | Encryption with test vectors, retransmission timeout |
| [mosh-client-rs](https://github.com/wandcs/mosh-client-rs), only the documents in `docs` and the README, not the code | MIT or Apache-2.0 | Field numbers, compression, fragments, the exchange that ends a session. Its authors record that this comes from observing released programs |
| [Re-deriving Mosh from Packet Captures](https://mahui.me/en/blog/shellby-mosh-clean-room/) | Public article | Confirms the field numbers and the envelope |
| [How Mosh Works](https://roamtty.com/en/blog/how-mosh-works/) | Public article | Opening a new local port after ten seconds of silence |
| [Manual of mosh-server](https://manpages.ubuntu.com/manpages/jammy/man1/mosh-server.1.html) | Public manual | The command line and its answer |
| The released programs `mosh-server` 1.3.2 and 1.4.0, run as black boxes | Not distributed | The repaint after a new size, cursor keys, checks of everything above |

Not from any source, but our own choice: the limits on memory, the replay window, which
state an instruction starts from after a loss, slower repetition while the server is out of
reach, and sending sizes one at a time.
