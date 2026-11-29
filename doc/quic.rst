QUIC Module Documentation
=========================

.. include:: replace.txt
.. highlight:: cpp

The ``quic`` module implements the QUIC transport protocol of the IETF
(RFC 9000, RFC 9002) in |ns3|, together with the extensions that the QUIC
working group has standardized. It descends from the module of the SIGNET Lab
of the University of Padova and has since been rewritten to follow the RFCs
on the wire. The packets have the structure and the size they have on a real
network; the cryptography is emulated and costs nothing, so a simulation sees
the bytes, the round trips and the timers of a real handshake without any key.

The source code lives in the directory ``contrib/quic``. The module is a
transport: HTTP/3, QPACK and MASQUE are out of scope. The ``erldp`` and
``epmd`` modules use it to run the Erlang distribution over QUIC.

Scope and Limitations
---------------------

What the model does:

- Packets, headers, frames and transport parameters as RFC 9000, Sections 12,
  17, 18 and 19, with connection ids of 1 to 20 bytes, packet numbers of up to
  62 bits (truncated and recovered as in Appendix A), coalesced packets, and a
  16-byte tag at the end of every protected packet.
- Streams with flow control, final sizes, stream and connection limits, and
  the stream schedulers (FIFO, round-robin, priority, EDF).
- The handshake of RFC 9001 with TLS 1.3 messages of real framing and size,
  Retry, NEW_TOKEN, session tickets, 0-RTT, key update and the discard of the
  keys of the Initial and Handshake levels.
- Loss detection and congestion control of RFC 9002, with CUBIC (RFC 9438),
  NewReno, BBR version 1 and BBR version 3, pacing, path MTU discovery and
  ECN with validation (RFC 9000, Section 13.4).
- Client-initiated migration with path validation, stateless reset, and
  Version Negotiation.
- The extensions DATAGRAM (RFC 9221), the GREASE bit (RFC 9287), QUIC version 2
  with compatible version negotiation (RFC 9369, RFC 9368), RESET_STREAM_AT,
  ACK frequency, and receive timestamps (the last two as drafts).
- qlog output of the connections.

What it does not do:

- There is no cryptography. Headers are not protected and the tag is a block of
  zeros, so a capture cannot be decrypted and the module cannot interoperate
  with another stack.
- Multipath (RFC 10069) and ``preferred_address`` are not implemented.
- The Retry integrity tag is not computed, and the tokens are random bytes that
  the server remembers.
- The packets of the Initial and Handshake levels are not counted in the bytes
  in flight, and the packet number counters of the sender have 32 bits, which a
  simulation does not reach.
- The module has no DPLPMTUD search beyond the step search of msquic, and does
  not read ICMP messages.

``doc/CONFORMANCE.md`` lists, section by section, what each RFC asks of the
model and which test covers it.

Design
------

``QuicL4Protocol`` sits on UDP sockets and demultiplexes datagrams by
connection id. It separates coalesced packets, marks datagrams with the ECN
codepoint, and creates a socket for each new connection. ``QuicSocketBase`` is
the connection: it owns the streams (``QuicStreamBase``, held by
``QuicL5Protocol``), the transmit buffer, the congestion controller and the
timers. ``quic-socket-handshake.cc`` holds the handshake: one packet number
space for each of the Initial, Handshake and application levels, with its own
ACK, loss timer and probe timer for the first two.

``QuicTlsEmulator`` builds the TLS messages. They have the framing of RFC 8446
and a real list of extensions, among them ALPN and the quic_transport_parameters
extension, and the rest is filler of the length that a real message has. The
sizes come from the attribute ``TlsProfile`` (``ecdsa``, ``rsa``, ``pq-hybrid``,
each with an optional ``+mtls``) and were measured with OpenSSL 3.0.

The congestion controllers are ``QuicCubic``, ``QuicCongestionControl``
(NewReno), ``QuicBbr`` and ``QuicBbrV3``, chosen with the ``SocketType``
attribute of ``QuicL4Protocol``. BBR version 3 follows draft-ietf-ccwg-bbr-07.

Cryptography
~~~~~~~~~~~~

Every protected packet carries a 16-byte tag of zeros, so packets have their
real size. The keys are states: a level becomes available when the handshake
message that gives it arrives, and the Key Phase bit changes on a key update.
The usage limits of the algorithms are not modeled.

Usage
-----

Helpers
~~~~~~~

``QuicHelper::InstallQuic`` installs the module on the nodes in place of the
transport part of ``InternetStackHelper``. ``QuicHelper::EnableQlog`` logs the
connections of the nodes in qlog format::

  NodeContainer nodes;
  nodes.Create(2);
  InternetStackHelper internet;
  internet.Install(nodes);
  QuicHelper quic;
  quic.InstallQuic(nodes);
  QuicHelper::EnableQlog(nodes, "qlog");

  Ptr<Socket> socket = Socket::CreateSocket(nodes.Get(0), QuicSocketFactory::GetTypeId());

Like msquic, the module lets the peer open no stream until the application
allows some: ``MaxStreamIdBidi`` and ``MaxStreamIdUni`` are 0 by default and
must be raised on both ends.

Attributes
~~~~~~~~~~

The attributes of ``ns3::QuicSocketBase`` that most simulations touch:

- ``MaxStreamIdBidi``, ``MaxStreamIdUni``, ``MaxStreamData``, ``MaxData``: the
  limits announced to the peer.
- ``IdleTimeout``, ``KeepAliveInterval``: the idle timer and the keep-alive
  PING.
- ``SchedulingPolicy``: the stream scheduler.
- ``TlsProfile``, ``CertificateChainLength``, ``Alpn``: the handshake.
- ``KeyUpdatePackets``: packets after which an end starts a key update.
- ``EnableEcn``: mark datagrams with ECT(0) and react to CE.
- ``MaxDatagramFrameSize``, ``DatagramQueueSize``: DATAGRAM frames.
- ``GreaseQuicBit``, ``ResetStreamAt``, ``AvailableVersions``,
  ``MaxReceiveTimestampsPerAck``, ``ReceiveTimestampsExponent``: the
  extensions.
- ``PersistentCongestionByPto``: the msquic rule for persistent congestion
  instead of RFC 9002, Section 7.6.
- ``DisableActiveMigration``, ``MaxPacketSize``, ``InitialPacketSize``,
  ``EnableMtuDiscovery``.

``ns3::QuicL4Protocol`` has ``SocketType`` (the congestion controller),
``ConnectionIdLength``, ``RetryEnabled``, ``QlogDirectory`` and
``0RTT-Handshake``. Any attribute can be set for a whole run with
``NS_ATTRIBUTE_DEFAULT``; ``QlogDirectory`` turns qlog on for an unmodified
program.

Traces
~~~~~~

The trace sources of ``QuicSocketBase``: ``Tx`` and ``Rx`` (packets with their
header), ``CongestionWindow``, ``SlowStartThreshold``, ``CongState``, ``RTT``,
``RTO``, ``Metrics``, ``PacketLost``, ``PacketAcked``, ``PtoExpired``,
``LossTimer``, ``SpuriousLoss``, ``KeyUpdate``, ``EcnCounts``, ``DatagramRx``,
``DatagramDropped``, ``ReceiveTimestamp``, ``StreamReset``, ``NextTxSequence``
and ``HighestSequence``; ``BbrState`` on ``QuicBbrV3``.

Examples and Tests
------------------

- ``quic-example``: a client and a server over a point-to-point link.
- ``quic-loss-stress``: moves data on several streams in both directions over
  a link with random loss and exits with 0 only if every byte arrives. It
  covers the congestion controllers, 0-RTT (``--zrtt``) and Version
  Negotiation (``--vn``).
- ``quic-video-streaming``: a video, an audio and a metadata flow over one
  connection, with QUIC or TCP, which measures the delivery delay of each flow.

The test suites are ``quic``, ``quic-features``, ``quic-wire``,
``quic-frames``, ``quic-streams``, ``quic-datagrams``, ``quic-handshake``,
``quic-qlog``, ``quic-ecn``, ``quic-extensions`` and ``quic-bbr3``; run one with
``./test.py -s quic`` or ``build/utils/ns3-dev-test-runner-default --suite=name``.
``test/TESTS.md`` maps each feature to its test case.

Validation
----------

Besides the test suites, three tools check the module from outside the
simulator: ``test/tools/quic_pcap_lint.py`` reads a capture and checks the
bytes against the rules of the RFCs, ``test/tools/validate_qlog.py`` checks
the qlog files against the schema of the drafts, and ``test/oracle.sh`` runs
34 scenarios and compares their results with recorded values. The parsers are
fuzzed under ASAN and UBSAN. The RFC 9001 Appendix A vectors, the variable
length integers and packet number recovery of RFC 9000 are tests of the
``quic-wire`` suite.

References
----------

[`1 <https://www.rfc-editor.org/rfc/rfc9000>`_] RFC 9000, QUIC: A UDP-Based Multiplexed and Secure Transport.

[`2 <https://www.rfc-editor.org/rfc/rfc9001>`_] RFC 9001, Using TLS to Secure QUIC.

[`3 <https://www.rfc-editor.org/rfc/rfc9002>`_] RFC 9002, QUIC Loss Detection and Congestion Control.

[`4 <https://www.rfc-editor.org/rfc/rfc9221>`_] RFC 9221, An Unreliable Datagram Extension to QUIC.

[`5 <https://www.rfc-editor.org/rfc/rfc9287>`_] RFC 9287, Greasing the QUIC Bit.

[`6 <https://www.rfc-editor.org/rfc/rfc9368>`_] RFC 9368, Compatible Version Negotiation for QUIC.

[`7 <https://www.rfc-editor.org/rfc/rfc9369>`_] RFC 9369, QUIC Version 2.

[`8 <https://www.rfc-editor.org/rfc/rfc9438>`_] RFC 9438, CUBIC for Fast and Long-Distance Networks.

[`9 <https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/>`_] draft-ietf-ccwg-bbr, BBR Congestion Control.

[`10 <https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/>`_] draft-ietf-quic-qlog-main-schema and draft-ietf-quic-qlog-quic-events.
