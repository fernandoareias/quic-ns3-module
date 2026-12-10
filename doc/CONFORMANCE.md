# Conformance matrix

What the module does of each RFC and draft of the IETF QUIC working group, section by section. The
status is the state of the module on the branch `rfc-alignment` at the start of the alignment work
(2026-11-26), taken from reading the code and from the test suites. The last column names the phase
of the plan that closes the item. A row is updated, with the test that shows it, when its phase
ends.

Status: **done** follows the document; **partial** follows it in part; **divergent** does something
else; **missing** is not implemented; **n/a** does not apply to a simulator.

Evidence: a test case of the suites `quic` and `quic-features` (see `test/TESTS.md`), a rule of the
packet linter (`test/tools/quic_pcap_lint.py`) or a case of `quic-wire` and `quic-frames`.

## RFC 8999 (invariants)

| Section | Requirement | Status | Phase | Note |
|---|---|---|---|---|
| 5.1 | Long header: form bit, version, connection id lengths and ids | done | | quic-wire: header vectors |
| 5.2 | Short header: form bit, destination id of agreed length | done | | quic-wire: header forms |
| 5.4 | Version Negotiation packet | done | | quic-wire: header forms; quic-features: version negotiation |
| 6 | Key update | partial | F8 | The Key Phase bit changes after `KeyUpdatePackets` packets or `InitiateKeyUpdate ()`, once a packet with the current keys was acknowledged, and the peer follows (quic-handshake); no AEAD usage limits, no KEY_UPDATE_ERROR |

## RFC 9000 (transport)

| Section | Requirement | Status | Phase | Note |
|---|---|---|---|---|
| 2, 3 | Streams: ids, types, send and receive states | partial | F4 | The receive states follow Section 3.2 (quic-streams); the send side does not reach DATA_RECVD or RESET_RECVD, because the ACKs are not tied to streams |
| 4.1, 4.2 | Flow control per stream and per connection | partial | F4 | Credit advances on in-order delivery, not on `Recv()`; the limits of the module are 32 bits |
| 4.5 | Final size | done | | quic-streams: offset plus length, copies after DATA_READ, RESET_STREAM after the data |
| 5.1 | Connection ids: variable length, NEW and RETIRE_CONNECTION_ID | partial | F3 | Each end has its own id of 1 to 20 bytes (quic-features: connection ids); the NEW_CONNECTION_ID codec still stores the id as given |
| 5.2 | Receiving packets: demultiplexing by connection id | partial | F5 | IPv4 only; no zero-length ids |
| 6 | Version negotiation | partial | F9 | The client discards a list that holds its version; with no common version it sends CONNECTION_CLOSE instead of abandoning the attempt in silence |
| 7.2 | The client picks a random Destination Connection ID of at least 8 bytes; the server picks its own id | done | | quic-features: connection ids |
| 7.3 | Authenticating connection ids with transport parameters | done | | initial_source, original_destination and retry_source are checked, with and without Retry (quic-handshake) |
| 7.4 | Transport parameters; remembering them for 0-RTT | done | | quic-wire: RFC 9001 appendix A.2, defaults, invalid values; the client remembers them for 0-RTT |
| 8.1 | Address validation: Retry, NEW_TOKEN, 3x amplification limit | done | | `RetryEnabled` makes a server answer the first Initial with a Retry; NEW_TOKEN after the handshake lets the next connection skip it; the 3x limit counts datagram bytes (quic-handshake); tokens are random bytes the server remembers, not encrypted ones |
| 8.2 | Path validation | done | | quic: migration cases |
| 9 | Connection migration | partial | F11 | Client-initiated, with path validation, and to the `preferred_address` of the server (`quic-extensions`); no multipath |
| 10.1 | Idle timeout | done | | quic: idle timeout cases |
| 10.2 | Closing and draining | done | | |
| 10.3 | Stateless reset | done | | quic: stateless reset |
| 11 | Error handling | partial | F4 | Malformed frames and unknown types close the connection (quic-frames); the stream-level errors of Section 4.5 are still to do |
| 12.2 | Coalescing packets | done | | The server sends its Initial and Handshake packets in one datagram and the client its Initial ACK and Handshake packet (quic-handshake); quic-datagrams covers reception |
| 12.3 | Packet numbers: one space per encryption level | partial | | Initial, Handshake and application data packets have their own counters, from 0; the header truncates and recovers them as in Appendix A and ACK frames hold 62 bits, but the sent-packet list and the counters of the application space hold 32 bits |
| 12.4 | Frames allowed in each packet type | partial | F7 | Initial and Handshake packets carry only ACK, CRYPTO, PING, PADDING and CONNECTION_CLOSE, and the receiver closes the connection otherwise; 0-RTT and 1-RTT packets are not checked yet |
| 13.2 | Generating acknowledgements | done | | quic-features: delayed ACK |
| 13.4 | ECN | done | | `EnableEcn` marks packets with ECT(0), counts the codepoints received, validates the path (an ACK without counts, counts that go down or too few counts fail it) and stops marking on failure (quic-ecn); ECT(1) is counted but not sent |
| 14.1 | Initial datagrams of at least 1200 bytes | done | | quic-features: Initial datagram; PADDING frames, exactly the InitialPacketSize; a server discards smaller ones |
| 14.3 | Path MTU discovery | partial | | msquic-style search from 1288 bytes in steps of 80; no black-hole detection and no ICMP; the budget follows the connection id length (quic-features: no fragmentation) |
| 15 | Versions; reserved versions | done | | Versions 1 and 2, reserved versions in Version Negotiation lists (quic-extensions) |
| 16 | Variable-length integers | done | | quic-wire: Appendix A.1 |
| 17.2 | Long header packets | done | | quic-wire: RFC 9001 appendix A.2, A.3 |
| 17.2.5 | Retry | done | | Sent and handled (quic-handshake); the integrity tag is the 16 zero bytes of the other tags |
| 17.3 | Short header packets | done | | quic-wire: header forms |
| 17.4 | Spin bit | done | | quic: spin bit; the `SpinBit` attribute turns it off (random values), the one-in-16 policy is left to the application |
| 18.2 | Transport parameters | done | | All of them, with preferred_address (IPv4) and initial_max_path_id; carried in the quic_transport_parameters extension of the ClientHello and EncryptedExtensions |
| 19.1 to 19.2 | PADDING, PING | done | | quic-frames |
| 19.3 | ACK | done | | quic-frames: bytes, invalid ranges |
| 19.3.2 | ACK with ECN counts | done | | Sent when an endpoint has seen ECN codepoints and handled on receipt (quic-ecn, quic-frames) |
| 19.4, 19.5 | RESET_STREAM, STOP_SENDING | done | | quic-frames: 62-bit error codes |
| 19.6, 19.7 | CRYPTO, NEW_TOKEN | done | | Both are sent, received and retransmitted (quic-handshake) |
| 19.8 | STREAM | done | | quic-frames: LEN, OFF and FIN bits; a length of zero is zero; the sender always writes LEN |
| 19.9 to 19.14 | MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, *_BLOCKED | done | | |
| 19.15, 19.16 | NEW_CONNECTION_ID, RETIRE_CONNECTION_ID | done | | quic-frames: ids of 1 to 20 bytes |
| 19.17, 19.18 | PATH_CHALLENGE, PATH_RESPONSE | done | | |
| 19.19, 19.20 | CONNECTION_CLOSE, HANDSHAKE_DONE | done | | quic-frames |
| 20 | Error codes | partial | F3, F4 | |

## RFC 9001 (TLS)

| Section | Requirement | Status | Phase | Note |
|---|---|---|---|---|
| 4 | CRYPTO frames carry the TLS handshake | done | | ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify and Finished, with the sizes of a real handshake (profiles ecdsa, rsa, pq-hybrid, mtls) and ALPN |
| 4.1.2 | The handshake is confirmed by HANDSHAKE_DONE | done | | The server confirms when it has the client's Finished, the client on HANDSHAKE_DONE |
| 4.6 | 0-RTT with session tickets | done | | The server sends a NewSessionTicket in a CRYPTO frame of a 1-RTT packet, the client keeps it with the server's transport parameters and sends 0-RTT data behind its Initial when it has one; the server accepts early data only for a ticket it issued and when its stack allows 0-RTT (quic-handshake) |
| 4.9 | Discarding Initial and Handshake keys | done | | The client drops the Initial level when it sends its first Handshake packet, the server when it reads one; both drop the Handshake level when the handshake is confirmed |
| 5 | Packet protection (size: 16-byte tag) | partial | F5 | The tag is there (zeros) and counted in the path MTU; the cryptography stays emulated |
| 5.8 | Retry integrity tag | divergent | | 16 bytes that are not computed |
| 8.1 | ALPN | done | | `Alpn`; no protocol in common is CRYPTO_ERROR 0x178 (quic-handshake) |

## RFC 9002 (recovery)

| Section | Requirement | Status | Phase | Note |
|---|---|---|---|---|
| 5 | RTT estimation | done | | A sample from the largest newly acknowledged ack-eliciting packet of each ACK, the handshake levels included; min_rtt ignores the ack delay; the delay is capped and used after the handshake is confirmed |
| 6.1 | Packet and time thresholds | partial | F8 | A hole when the largest acknowledged packet is not in the sent list |
| 6.2 | Probe timeout | partial | F8 | The Initial and Handshake levels have a timer with backoff of their own; the application space has one timer for the connection |
| 6.4 | Discarding a packet number space | partial | F8 | The keys and the state of the Initial and Handshake levels are discarded as RFC 9001, Section 4.9 says |
| 7.1 to 7.4 | NewReno, slow start, recovery | done | | quic: RFC 9002 cases |
| 7.6 | Persistent congestion | done | | The RFC duration test is the default; `PersistentCongestionByPto=true` selects the rule of msquic; BBR version 1 does not use it |
| 7.7 | Pacing | partial | | msquic scheme |
| 7.8 | Application-limited sender | divergent | | msquic rule in CUBIC |
| 2 | bytes_in_flight counts every packet in flight | done | | Every ack-eliciting packet of the application space counts with its header and tag, and a packet declared lost stops counting; the handshake levels are not counted |
| B.7 | ECN-CE as a congestion signal | done | | An increase of the CE count is one congestion event per recovery epoch, through the controller, without retransmission (quic-ecn) |

## Extensions and drafts

| Document | Status | Phase |
|---|---|---|
| RFC 9221 (DATAGRAM) | done: `MaxDatagramFrameSize` announces it, `SendDatagram ()` queues a datagram that is sent within the congestion window and never again; frames that were not agreed to or are too large close the connection (quic-extensions) | F9 |
| RFC 9287 GREASE bit | done: `GreaseQuicBit` announces it; with both ends, Handshake and 1-RTT packets get a random Fixed Bit and a stack that did not announce drops them (quic-extensions) | F9 |
| RFC 9368 compatible version negotiation | done: `AvailableVersions` and the version_information parameter; a server moves to the first shared version when it is compatible, the client follows and checks the Chosen Version, with VERSION_NEGOTIATION_ERROR (0x11) otherwise (quic-extensions) | F9 |
| RFC 9369 QUIC version 2 | done: version 0x6b3343cf with its packet type bits, started with `InitialVersion` or reached by compatible negotiation; the cryptographic changes (salt, labels) do not apply to emulated keys (quic-extensions, quic-wire, the linter) | F9 |
| RFC 10069 Multipath | partial | F11 | Frames and initial_max_path_id on the wire (`quic-extensions`: multipath frames); no negotiation, no per-path packet number spaces, recovery or congestion control |
| RFC 9438 CUBIC | done: the target uses the smoothed RTT, alpha_cubic becomes 1 when the estimate reaches W_max, growth is capped at 1.5 times per RTT; msquic's rule for an application-limited sender and HyStart++ off by default stay as choices | F8 |
| RFC 9406 HyStart++ | done (off by default) | |
| RFC 8899 DPLPMTUD | partial | F5 |
| draft-ietf-quic-reliable-stream-reset-11 | done: `ResetStreamAt` announces parameter 0x1d, `QuicSocketBase::ResetStreamAt ()` sends frame 0x24 after discarding what was not sent, lost bytes beyond the reliable size are not sent again, the receiver delivers the reliable bytes and then resets (quic-extensions); the reliable size is capped at what was already sent | F9 |
| draft-ietf-quic-ack-frequency-14 | partial: the frames 0xaf and 0x1f, min_ack_delay, the threshold of the draft (an ACK once more than the threshold of ack-eliciting packets arrived) and a requested delay that respects the peer's min_ack_delay; IMMEDIATE_ACK is received, and sent with a PING probe of a PTO when the peer announced min_ack_delay | F9 |
| draft-ietf-quic-receive-ts-04 | done: the parameters 0x1fed5311 and 0x1fed5312 and the frames 0x03178307 and 0x03178308 (temporary values, kept in `quic-draft-constants.h`), at most `MaxReceiveTimestampsPerAck` timestamps per ACK, newest first, scaled by the sender's exponent, in 1-RTT packets only; the sender of the data gets them from the `ReceiveTimestamp` trace, not yet from its controller (quic-extensions) | F10 |
| draft-ietf-quic-qlog-main-schema-15, quic-events-14 | partial (JSON-SEQ writer, connection, packet, recovery and timer events; no alpn, stream or path events, no drops for packets of unknown connections) | F6 (rest in F7 to F11) |
| draft-ietf-ccwg-bbr-07 (BBRv3) | done: `ns3::QuicBbrV3` with Startup, Drain, ProbeBW_DOWN, CRUISE, REFILL and UP, ProbeRTT, a maximum bandwidth filter of two cycles, inflight_longterm raised and lowered by probes, bw_shortterm and inflight_shortterm, a headroom of 15%, a loss threshold of 2%, extra_acked and the pacing margin of 1% (quic-bbr3); BBRv1 stays as `QuicBbr`; the quantization budget uses the segment size and the handling of an idle restart is not done | F10 |
| RFC 9308, 9312 (applicability, manageability) | checklist at the end of the work | F12 |
| RFC 9114, 9204 (HTTP/3, QPACK), draft-ietf-quic-address-discovery, load-balancers, extended-key-update, qmux, retry-offload | out of scope | |

## Linter baseline

`test/tools/lint_examples.sh` on the pcaps of `quic-example`, `erldp-transport-comparison` and
`epmd-simulator-quic` (2026-11-26, 663 datagrams): 1129 violations, of them R-hdr-04 30, R-hdr-05
147, R-frame-02 484, R-frame-04 2 and R-hs-02 466. The count is a lower bound, because a packet that
cannot be parsed hides the rules that would follow. It goes to zero as the phases F2 to F8 close.
