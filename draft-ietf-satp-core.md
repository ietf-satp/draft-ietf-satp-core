---

stand_alone: yes
pi:
  rfcedstyle: yes
  toc: yes
  tocindent: yes
  tocdepth: 4
  sortrefs: yes
  symrefs: yes
  strict: yes
  comments: yes
  inline: yes
  text-list-symbols: o-*+
  compact: yes
  subcompact: no

title: Secure Asset Transfer Protocol (SATP) Core
abbrev: SATP Core
docname: draft-ietf-satp-core-latest
category: std

ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Secure Asset Transfer Protocol"

stream: IETF
keyword: Internet-Draft
consensus: true

venue:
  group: "Secure Asset Transfer Protocol"
  type: "Working Group"
  mail: "sat@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/sat/"
  github: "ietf-satp/draft-ietf-satp-core"
  latest: "https://ietf-satp.github.io/draft-ietf-satp-core/draft-ietf-satp-core.html"

author:

  -
    ins: M. Hargreaves
    name: Martin Hargreaves
    organization: Quant Network
    email: martin.hargreaves@quant.network
  -
    ins: T. Hardjono
    name: Thomas Hardjono
    organization: MIT
    email: hardjono@mit.edu
  -
    ins: R. Belchior
    name: Rafael Belchior
    organization: INESC-ID
    email: rafael.belchior@tecnico.ulisboa.pt
  -
    ins: V. Ramakrishna
    name: Venkatraman Ramakrishna
    organization: IBM
    email: vramakr2@in.ibm.com
  -
    ins: A. Chiriac
    name: Alex Chiriac
    organization: Quant Network
    email: alexandru.chiriac@quant.network

  -
    ins: M. Gfeller
    name: Martin Gfeller
    organization: Swisscom
    email: mgf@acm.org

informative:

  RFC8785: RFC8785

  NIST:
    author:
    - ins: D. Yaga
    - ins: P. Mell
    - ins: N. Roby
    - ins: K. Scarfone
    date: October 2018
    target: https://doi.org/10.6028/NIST.IR.8202
    title: NIST Blockchain Technology Overview (NISTIR-8202)

  ETH:
    author:
    - ins: V. Buterin
    date: 2018
    target: https://ethereum.org
    title: Ethereum - A next-generation smart contract and decentralized application platform

  BTC:
    author:
    - ins: S. Nakamoto
    date: 2008
    target: https://bitcoin.org/bitcoin.pdf
    title: Bitcoin - A Peer-to-Peer Electronic Cash System

  XRP:
    author:
    - ins: D. Schwartz
    - ins: N. Youngs
    - ins: A. Britto
    date: 2014
    target: https://ripple.com/files/ripple-consensus-whitepaper.pdf
    title: The Ripple Protocol Consensus Algorithm

  ECDSA:
    author:
    date: February 2023
    target: https://doi.org/10.6028/NIST.FIPS.186-5
    title: Digital Signature Standard (FIPS 186-5)

  MICA:
    author:
    - ins: European Commission
    date: June 2023
    target: https://www.esma.europa.eu/esmas-activities/digital-finance-and-innovation/markets-crypto-assets-regulation-mica
    title: EU Directive on Markets in Crypto-Assets Regulation (MiCA)

  BELC:
    author:
    - ins: R. Belchior
    - ins: A. Vasconcelos
    - ins: M. Correia
    - ins: T. Hardjono
    date: April 2024
    target: https://doi.org/10.1016/j.future.2021.11.004
    title: Hermes - A Fault-tolerant Middleware for Blockchain Interoperability

  W3CVC:
    author:
    - ins: W3C
    date: September 2025
    target: https://www.w3.org/TR/vc-overview/
    title: Verifiable Credentials Overview

  ARCH:
    author:
    - ins: T. Hardjono
    - ins: M. Hargreaves
    - ins: N. Smith
    - ins: V. Ramakrishna
    date: June 2024
    target: https://datatracker.ietf.org/doc/draft-ietf-satp-architecture/
    title: Secure Asset Transfer (SAT) Interoperability Architecture



normative:
  RFC7519: RFC7519
  RFC8259: RFC8259
  RFC7515: RFC7515
  RFC7517: RFC7517
  RFC6749: RFC6749
  RFC7518: RFC7518
  REQ-LEVEL: RFC2119
  RFC9846: RFC9846
  RFC4648: RFC4648
  DATETIME: RFC3339
  RFC9110: RFC9110
  RFC5280: RFC5280
  RFC9457: RFC9457
  RFC6838: RFC6838
  RFC9266: RFC9266
  RFC9864: RFC9864
  RFC9964: RFC9964

  FIPS-202:
    date: August 2015
    target: https://doi.org/10.6028/nist.fips.202
    title: NIST - SHA-3 standard - permutation-based hash and extendable-output functions

--- abstract

This memo describes the Secure Asset Transfer Protocol (SATP) for digital assets. SATP is a protocol that operates between two gateways and transfers a digital asset from one gateway to another, each representing its corresponding digital asset network. The protocol establishes a secure channel between the endpoints and implements a 2-phase commit (2PC) to ensure the properties of transfer atomicity, consistency, isolation, and durability.

--- middle

# Introduction

{: #introduction-doc}

This memo proposes a secure asset transfer protocol (SATP) that is intended to be deployed between two gateway endpoints
to transfer a digital asset from an origin asset network to a destination asset network.
Readers are directed first to {{ARCH}} for a description of the architecture underlying the current protocol.

Both the origin and destination asset networks are assumed to be opaque
in the sense that the interior construct of a given network
is not read/write accessible to unauthorized entities.

The protocol utilizes the asset burn-and-mint paradigm whereby the asset
to be transferred is permanently disabled or destroyed (burned)
at the origin asset network and is re-generated (minted) at the destination asset network.
This is achieved through the coordinated actions of the peer gateways
handling the unidirectional transfer at the respective networks.

A gateway is assumed to be trusted to perform the tasks involved in the asset transfer.

The overall aim of the protocol is to ensure that the state of assets
in the origin and destination networks remains consistent,
and that asset movements into (out of) networks via gateways can be accounted for.

There are several desirable technical properties of the protocol.
The protocol must ensure that the properties of atomicity, consistency,
isolation, and durability (ACID) are satisfied.

The requirement of consistency implies that the
asset transfer protocol always leaves both asset networks
in a consistent state (that the asset is located in
one system/network only at any time).

Atomicity means that the protocol must guarantee
that either the transfer commits (completes) or entirely fails,
where failure is taken to mean there is no change to the
state of the asset in the origin (sender) asset network.

The property of isolation means that while a transfer
is occurring to a digital asset from an origin network,
no other state changes can occur to the asset.

The property of durability means that once
the transfer has been committed by both gateways,
this commitment must hold regardless of subsequent
unavailability (e.g., crash) of the gateways implementing the SATP protocol.


The endpoints at the respective gateways should provide access to credentials
(or other identification mechanisms) to prove the legal owner (or operator) of the gateway.
An example of credentials includes X.509 certificates.



# Conventions used in this document

{: #conventions}

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL"
in this document are to be interpreted as described in RFC 2119 {{REQ-LEVEL}}.

In this document, these words will appear with that interpretation when, and only when, they
appear in all capitals, as shown here. Lower case uses of these words are not to be
interpreted as carrying significance described in RFC 2119.

# Terminology

{: #terminology-doc}

The following is some terminology used in the current document, some borrowed from {{NIST}}:

- Digital asset: digital representation of a value or of a right that is able to be
  transferred and stored electronically using distributed ledger technology or similar technology {{MICA}}.

- Asset network: A monolithic system or a set of distributed systems that manage digital assets.
  For brevity of description, the term "asset network" will often be shortened to "network".

- Originator: Person or organization in an origin network seeking
  the transfer of a digital asset to a beneficiary located in a
  remote network.

- Beneficiary: Person or organization in an destination network
  seeking to receive the transfer of a digital asset to from an
  originator located in a remote network.

- Client application: This is the application employed by a user
  to interact with a gateway.

- Gateway: The computer system functionally capable of acting
  as a gateway in an asset transfer.

- Sender gateway: The gateway that initiates a unidirectional asset transfer.

- Recipient gateway: The gateway that is the recipient side of
  a unidirectional asset transfer.

- Claim: An assertion made by an Entity. The terms Claim, Claim Name, and Claim Value are as defined in [RFC7519].

- Claim Type: The intended use of a claim in the context of the message flows (e.g., asset lock claim).

- Gateway Claim: An assertion made by a Gateway regarding the status or
  condition of resources (e.g., assets, public keys, etc.)
  accessible to that gateway (e.g., within its asset network or system).


# The Secure Asset Transfer Protocol

{: #satp-protocol}

## Overview

{: #satp-overview}

The Secure Asset Transfer Protocol (SATP) is a gateway-to-gateway protocol used by a sender gateway with a recipient gateway to perform a unidirectional transfer of a digital asset.

The protocol defines a number of API endpoints, resources, identifier definitions, and message flows corresponding to the asset transfer between the two gateways.

The current document pertains to the interaction between gateways through API2 {{ARCH}}.

~~~
                 +----------+                +----------+
                 |  Client  |                | Off-net  |
          ------ |   (App)  |                | Resource |
          |      +----------+                +----------+
          |           |                      |   API3   |
          |           |                      +----------+
          |           |                           ^
          |           V                           |
          |      +---------+                      |
          V      |   API1  |                      |
       +-----+   +---------+----+        +----+---------+   +-----+
       |     |   |         |    |        |    |         |   |     |
       | Net.|   | Gateway |API2|        |API2| Gateway |   | Net.|
       | NW1 |---|    G1   |    |<------>|    |    G2   |---| NW2 |
       |     |   |         |    |        |    |         |   |     |
       +-----+   +---------+----+        +----+---------+   +-----+
                               Figure 1
~~~

## SATP Model

{: #the-satp-model}

The model for SATP is shown in Figure 1 {{ARCH}}.
The Client (application) interacts with its local gateway (G1) over an interface (API1) in order to provide instructions to the gateway with regard to actions on assets and related resources located in the local system or network (NW1).

A gateway G1 can initiate an Asset Transfer on behalf of the originator. It will be referred to as the sender gateway or G1 in this specification, whereas the gateway G2
at the transfer's destination network (NW2) is referred to as recipient gateway. Each gateway may be a sender or recipient, but the role is fixed for an Asset Transfer
once it is started.

Gateways interact with each other over a gateway interface (API2). A given gateway may be required to access resources that are not located in network NW1 or network NW2. Access to these types of resources is performed over an off-network interface (API3).

## Required Gateway Operations on Asset Networks

{: #required-gw-ops}

Gateways are assumed to have the capabilities to lock, unlock, burn, mint, and assign assets in the asset network that they serve. These mechanisms are specific to a network and may or may not be the same as the mechanisms of the other network.

See section {{<lock-mechanism}} for the locking mechanism and section {{<assertion-claims}} for the assertion claims.


## Stages of the Protocol

{: #satp-flowtypes}

The SATP protocol defines three stages for a unidirectional asset transfer:

- Transfer Initiation stage (Stage-1): These flows deal with commencing a transfer from one gateway to another. In this stage, the sender gateway delivers a proposal containing the parameters agreed upon in Stage-0.

- Lock-Assertion stage (Stage-2):
  These flows deal with the conveyance of signed assertions from the sender gateway to the recipient gateway regarding the locked status of an asset at the origin network.

- Commitment Preparation and Finalization stage (Stage-3):
  These flows deal with the asset transfer and commitment establishment between two gateways.

To clarify the discussion, the interactions between the peer gateways before the transfer initiation stage are referred to as the setup stage (Stage-0), which is outside the scope of the current specification.

The Stage-1, Stage-2, and Stage-3 flows will be discussed below.

## Gateway Cryptographic Keys

SATP recognizes the following cryptographic keys which are intended for distinct purposes within the different stages of the protocol.

- Gateway signature public key-pair: This is the key-pair utilized by a gateway to sign assertions and receipts digitally.
  These are described in section {{<satp-message-signatures}}.

- Gateway identity public key pair: This is the key-pair that uniquely identifies a gateway.

- Gateway-owner identity public key pair: This is the key-pair that identifies the owner (e.g., legal entity) who is the legal owner of a gateway.

When peer gateways deliver public keys, these are expressed in JSON Web Key (JWK) format [RFC7517].

This document assumes that the relevant X.509 certificates are associated with these keys. However, the mechanism to obtain X.509 certificates is outside the scope of this specification.

The gateway secure channel establishment also uses a public key-pair, but this is not at the SATP protocol level. See section {{<transport-secure-channel}}.

# SATP Message Format, Identifiers, and Descriptors

{: #satp-messages-identifiers}

## Overview

{: #satp-message-identifier-overview}

This section describes the SATP message types, the format of the messages exchanged between two gateways, the format for resource descriptors and other related parameters.

The mandatory fields are determined by the message type exchanged between the two gateways (see section {{<satp-Stage0-section}}).

## Message structure and encoding

{: #satp-message-encoding}

All SATP messages exchanged between gateways MUST use the JSON format [RFC8259].

All JSON structures MUST be in canonical form as described in [RFC8785] before transmitting, hashing, or signing. This ensures that hashing and signing is reproducible.

Note that JSON structures in the examples in this document may contain strings that are abbreviated, as indicated by `...`.

### Structures encoded as base64 strings

{: #satp-base64-encoding}

Certain identifiers and attestations may be JSON structures or binary strings. If SATP messages specify a string field, the JSON structure
is converted to canonical form [RFC8785] and then encoded as base64 [RFC4648]. Binary strings are encoded as base64.


## SATP Message Digital Hashes, Signatures, and Key Types

{: #satp-message-signatures}

All SATP messages exchanged between gateways MUST be signed [ECDSA], using the JSON Web Signatures mechanism [RFC7515].

Signature algorithms used by gateways for SATP messages MUST be selected from the JSON Web Algorithms (JWA)
specification [RFC7518] and [RFC9964].

The key types defined in JSON Web Key (JWK) specification [RFC7517] SHOULD be used.


A gateway MUST implement ML-DSA-44 [RFC9964] for signatures.

A Gateway MUST implement SHAKE256 [FIPS-202] with the full 64 bytes digest encoded as 128 hexadecimal characters for all hashes
in this specification. Note that the digests are abbreviated in the examples in this specification.

When a more secure algorithm is recommended by IETF or NIST, a gateway SHOULD plan to support it.

A gateway MAY support other algorithms. Algorithms SHOULD be restricted to "Fully-Specified Algorithms" as defined in [RFC9864].
If gateways support other algorithms, the choice and key-type must be agreed upon between the gateways prior to the commencement
of the SATP protocol session. The algorithms name ('alg' entry in the IANA "JSON Web Signature and Encryption Algorithms" registry)
is included within the Transfer Initialization Claim body in the Transfer Proposal Message.




## SATP Message Format and Payloads



### Protocol version

{: #satp-protocol-version}

This refers to SATP protocol Version, encoded as "major.minor" (separated by a period symbol).

The current version is "1.0" defined in this specification. Implementations not understanding a future protocol version should raise an err_1.1.4 error (section {{<error-code-table}})  and cease the negotiation.

### Message Type

{: #satp-message-types}

This refers to the type of request or response to be conveyed in the message.

The possible values are defined in the urn:ietf:params:satp:core:msgtype namespace under the IANA SATP-registered
namespace urn:ietf:params:satp (see section {{<satp-iana-consideration}}):

- transfer-proposal-msg: This is the transfer proposal message from the sender gateway carrying the set of proposed parameters for the transfer.

- proposal-receipt-msg: This is the signed receipt message indicating acceptance of the proposal by the recipient gateway.

- transfer-commence-msg: Request to begin the commencement of the asset transfer.

- ack-commence-msg: Response to accept the commencement of the asset transfer.

- lock-assert-msg: Sender gateway has performed the lock of the asset in the origin network.

- assertion-receipt-msg: Recipient gateway acknowledges receiving the signed lock-assert-msg.

- commit-prepare-msg: Sender gateway requests the start of the commitment stage.

- ack-prepare-msg: Recipient gateway acknowledges receiving the previous commit-prepare-msg and agrees to start the commitment stage.

- commit-final-msg: Sender gateway has performed the extinguishment (burn) of the asset in the origin network.

- ack-commit-final-msg: Recipient gateway acknowledges receiving the signed commit-final-msg and has performed the asset creation and assignment in the destination network.

- commit-transfer-complete-msg: Sender gateway indicates closure of the current transfer session.

- error-msg: This message is used to indicate that an error has occurred at the SATP layer. It can be transmitted by either gateway.

- session-abort-msg: This message is used by a gateway to abort the current session.

### Digital Asset Identifier

This is the identifier that uniquely identifies the digital asset in the origin network which is to be transferred to the destination network.

The digital asset identifier is a value that is derived by the applications utilized by the originator and the beneficiary prior to starting the asset transfer.

The mechanism used to derive the digital asset identifier is outside the scope of the current document.

The digital asset identifier is a JSON object, which is encoded to a string as described in section {{<satp-base64-encoding}}.


### Asset Profile Identifier

This is the unique identifier of the asset schema or asset profile which defines the class or type of asset in question. The asset profile is relevant from a regulatory perspective.

In some cases the profile identifier may be needed by the recipient gateway at the destination network to evaluate whether the asset is permitted to enter the destination network.

The asset profile identifier is a JSON object, which is encoded to a string as described in section {{<satp-base64-encoding}}.

The formal specification of asset profiles and their identification is outside the scope of this document.

### Gateway Network ID (NetworkID)

The network identifier (NetworkID) is the unique alphanumeric string representing the asset network behind a gateway.
A gateway may simultaneously stand in front of multiple asset networks.  As such, for a specific asset transfer instance, both the sender gateway and recipient gateway must indicate which asset networks are the origin network and destination network, respectively.

The network identifier values of the origin network (senderGatewayNetworkId) and destination network (recipientGatewayNetworkId) must be communicated and agreed upon prior to the commencement of the asset transfer.
This selection is confirmed by peer gateways in the Transfer Initialization Claim that is transmitted within the Transfer Proposal Message.

The mechanism to allocate a globally unique network identifier is outside the scope of the current specification.



### Transfer-Context ID

This is the unique immutable identifier representing the application layer context of a single unidirectional transfer. The method to generate the transfer-context ID is outside the scope of the current document.

The transfer-context may be a complex data structure that contains all information related to a SATP execution instance. Examples of information contained in a transfer-context may include identifiers of sessions, gateways, networks, or assets related to the specific SATP execution instance. The sender gateway provides this value to the recipient gateway.

The transfer context identifier is a JSON object, which is encoded to a string as described in section {{<satp-base64-encoding}}.

The Transfer Context ID (transferContextId) value is established by the sender application (possibly with the assistance of the sender gateway) in the origin network. The value is then communicated to the receiving application in the destination network prior to the commencement of the SATP protocol.  Both the sender gateway and recipient gateway must understand how to process the transferContextId value. The value is used in the Transfer Proposal Message
(with message type satp:core:msgtype:transfer-proposal-msg) between the two gateways.

The mechanism to derive the Transfer Context ID value and to communicate it between the applications is outside the scope of the current specification.



### Session ID

This is the unique identifier representing a session between two gateways handling a single unidirectional transfer. This may be derived from the Transfer-Context ID at the application level. There may be several session IDs related to a SATP execution instance. Only one Session ID may be active for a given SATP execution instance. Session IDs may be stored in the transfer-context for audit trail purposes.

The sender gateway provides this value to the recipient gateway.

### Client Credential Types Supported by Gateways

{: #client-credentials}

SATP Gateways MUST support JSON Web Tokens (JWT) [RFC7519] with OAUth 2.0 [RFC6749] as the minimal credential type for authenticating incoming API calls from Client Applications (see Figure 1).

A gateway may support additional credential mechanisms, which may be advertised by the gateway through different mechanisms (e.g., a config file at a well-known endpoint). However, these mechanisms are out of scope for the current specification.

### Gateway Identifier

This is the unique identifier of the gateway service.  The gateway identifier MUST be uniquely bound to its SATP endpoint (e.g., via X.509 certificates).

This gateway identifier is distinct from the gateway operator business identifier (e.g., legal entity identifier (LEI) number).
A gateway operator may operate multiple gateways. Each of the gateways
within an asset network MUST be identified by a unique gateway identifier.

The mechanisms to establish the gateway identifier or the operator identifier are outside the scope of this specification.

### Payload Hash

This is the hash (digest) of the current message payload. This is utilized in some crucial messages within the SATP message flows to detect errors or attacks, where the payload-hash of the previously received message (from a sender gateway) is included in the response message to that sender gateway.

For example, the hash of the Transfer Proposal message from the sender gateway is included in the Transfer Commence message.
Similarly, the hash of the lock-assertion message (from the gateway at the origin network) is included in the
Lock Assertion Receipt Message (sent in response by the gateway at the destination network).

See section {{<satp-message-signatures}} for the hash algorithm that MUST be used.

### Asset Lock Mechanism within a Network

{: #lock-mechanism}

SATP gateways may be providing service to multiple types of asset networks, each of which may utilize different local mechanisms to immobilize (lock) a given asset as a way to provide exclusion in the case of multiple attempts to change the state of the asset.

The origin network and the destination network may in fact utilize distinct asset locking mechanisms, and the types of mechanisms to immobilize (lock) a given asset may have different convergence (finalization) speeds. Peer gateways must exchange information about the asset locking information in their respective network to enable both gateways to compute an approximate time of convergence (assetLockExpirationTime) and set timers for the transfer of the asset. A timer that expires too soon may result in the SATP protocol terminating too early before reaching the final commitment stage.

Currently, the most common types of mechanisms (networkLockType) to temporarily lock an asset in a network are (i) TIME_LOCK, (ii) HASH_LOCK, (iii) HASH_TIME_LOCK. Future updates to this specification may define new values, and implementations not supporting a value or not understanding a value MUST return error err_1.1.32 (see section {{<error-code-table}}).

Some examples of the use of lock mechanisms are as follows: Bitcoin [BTC] utilizes a time-lock for delays in some of its operations (e.g., nLockTime). Ethereum [ETH] uses a Hash-Lock mechanism for atomic swaps. Ethereum and Ripple [XRP] use Hashed Time-lock in their contracts (HTLC).

The exact definitions of these asset locking mechanisms are network-dependent and are out of the scope of the current work. The only information communicated between the gateways are the networkLockType, the assetLockExpirationTime, and the lockAssertionClaim and its format. There is no negotiation of these parameters between the gateways.



### Assertion Claims and Formats

{: #assertion-claims}

A gateway must provide a claim regarding the state of the asset in the origin network after the following operations (see section {{<required-gw-ops}}):

- Lock
- Burn
- Mint
- Assignment

The format of the assertion claim is specific to the network and is outside the scope of this specification.
Each gateway MUST provide a format that uses JSON [RFC8259]. This default format is denoted as '\<OP\>_ASSERTION_CLAIM_FORMAT_1',
where '\<OP\>' is specific to the operation.

A gateway MUST parse an assertion claim it receives but is NOT REQUIRED to validate it or to process its contents.

If the sender gateway offers other formats to the recipient gateway,
the selection must occur prior to the establishment of the session.


# Transport Considerations: HTTP

{: #transport-http}

## Transport requirements

The following properties are required from the transport that carries SATP messages between gateways:

- SATP messages between peer gateways are assumed to run over a secure transport, which provides gateway mutual authentication and confidentiality.
- For each SATP session, the secure transport is assumed to have cryptographic binding to the SATP messages within that session.
- The secure transport is assumed to provide message sequencing, message retransmissions, and replay attack detection.

In this specification, a secure transfer mechanisms such as HTTPS with TLS no less than 1.3
provides the transport. SATP messages are exchanged as HTTP requests between peer gateways, using https as the URI scheme.

While the protocol could be adapted to other transports (such as gRPC), this is outside the scope of this specification.

## Requests

A gateway MUST use the POST method to send messages to another gateway.

Gateways MUST support the use of the POST method to receive messages. It is NOT RECOMMENDED to support the use
of the GET method, because the messages may change the state of the protocol and are not idempotent [RFC9110].

All successful POST requests return an empty response with HTTP status code 204. Note that the reply from the gateway
receiving the request is always a separate request to the original sender gateway, rather than a response to the original
request. This prevents problems with timeouts on requests that take long to process.

If there is an error, an error status code and message are returned as the response (see section {{<satp-error-messages}}).


### Payload

{: #satp-message-format}

All SATP messages exchanged between gateways MUST use the JSON format [RFC8259], and MUST use `application/satp+json` as the application media type
([RFC6838]; see section {{<satp-iana-consideration}}).

### Headers

The standard HTTP headers are used, as well as the headers required for OAuth2 and JWT, as described in section {{<client-credentials}}.
No additional headers are required by this specification.

## Secure channel

{: #transport-secure-channel}

The peer gateways in SATP must establish a TLS session between them prior to starting the transfer initiation stage (Stage-0).
The TLS session continues until the transfer is completed at the end of the commitment establishment stage (Stage-3). The https URI scheme MUST be used.

TLS 1.3 [RFC9846] or later MUST be used.

Mutual TLS (mTLS) MUST be used to establish a connection. This means the HTTP server MUST request a certificate from the HTTP client and validate it ([RFC9846], section 4.4.2]).


## Channel binding

{: #tls-channel-binding}

TLS Channel Binding [RFC9266] links the lower-layer secure transport channel (TLS) with a higher-layer authentication protocol.
It proves to the higher-layer protocol that the parties authenticating at the application layer are the same endpoints
terminating the lower-layer secure channel.
It stops attackers from intercepting a lower-layer tunnel (Man-in-the-Middle) and relaying or tunneling authentication
credentials to a different session.

Gateways SHOULD implement TLS Channel Binding.


If a gateway implements TLS Channel Binding:

- the gateway must use the tls-exporter with label "EXPORTER-Channel-Binding" and no context value to obtain the Exported Keying Material (EKM).
  The 32-byte result must be base64 encoded [RFC4648] into a string.
- for each request being sent, it must include the EKM as the 'tlsUniqueSession' field in the JSON payload.
- for each received request, it must obtain the EKM itself as described above and compare the value to the field received in the request.
- if there is no match, the recipient gateway MUST raise an err_0.1.4 error (section {{<error-code-table}}) and terminate the connection.
- if the received request does not contain the field, the recipient gateway MAY raise an err_0.1.5 error (section {{<error-code-table}}) and terminate the connection.

If the recipient gateway implements TLS Channel Binding but the sending gateway does not, the recipient gateway MAY still choose to accept
the request, bypassing TLS Channel Binding.


## Reliability considerations

While HTTP ensures that requests arrive in sequence, a connection may drop, or a component may stop working while a request is being transmitted or processed.
Gateways should use long timeouts of at least 60 seconds to detect such failures. In case of a timeout or a failure, gateways should terminate the session and not retransmit the request.

If a duplicate or out-of-sequence request is detected by the gateway, the SATP protocol will terminate the session.

If a session terminates or a gateway crashes, the assets on a network may be left in an inconsistent state,
requiring crash recovery (see section {{<satp-abort-effectiveness-section}}).
Crash recovery is described in [BELC], but is outside the scope of this specification.

# Overview of Message Flows

{: #satp-flows-overview-section}

The SATP message flows are logically divided into three stages {{ARCH}}, with the preparatory stage denoted as Stage-0. How the tasks are achieved in Stage-0 is out of the scope of this specification.

The Stage-1 flows pertain to the initialization of the transfer between the two gateways.

After both gateways agree to commence the transfer at the start of Stage-2, the sender gateway G1 must deliver a signed assertion that it has correctly performed the relevant action on the asset within the origin network (NW1). Examples of actions by G1 include performing a temporary lock on the asset, or performing a permanent disablement (burn) of the asset in NW1.

If that signed assertion is accepted by gateway G2, it must in return transmit a signed receipt to gateway G1 that it has correctly performed the relevant corresponding action on the destination network (NW2). Examples of actions by G2 include creating (minting) a temporary asset under its control in NW2.

The Stage-3 flows commit gateways G1 and G2 to the burn and mint in Stage-2. The sender gateway G1 must make the lock on the asset in the origin network NW1 to be permanent (burn). The recipient gateway G2 must assign (mint) the asset in the destination network NW2 to the correct beneficiary.

The reader is directed to {{ARCH}} for further discussion of this model.

~~~
    App1  NW1          G1                     G2          NW2    App2
  ..|.....|............|......................|............|.....|..
    |     |            |       Stage 1        |            |     |
    |     |            |                      |            |     |
    |     |       (1.1)|--Transf. Proposal -->|            |     |
    |     |            |                      |            |     |
    |     |            |<--Proposal Receipt---|(1.2)       |     |
    |     |            |                      |            |     |
    |     |       (1.3)|---Transf. Commence-->|            |     |
    |     |            |                      |            |     |
    |     |            |<----ACK Commence-----|(1.4)       |     |
    |     |            |                      |            |     |
  ..|.....|............|......................|............|.....|..
    |     |            |       Stage 2        |            |     |
    |     |            |                      |            |     |
    |     |<---Lock----|(2.1)                 |            |     |
    |     |            |                      |            |     |
    |     |       (2.2)|----Lock-Assertion--->|            |     |
    |     |            |                      |            |     |
    |     |            |                 (2.3)|--Record--->|     |
    |     |            |                      |            |     |
    |     |            |<--Assertion Receipt--|(2.4)       |     |
    |     |            |                      |            |     |
  ..|.....|............|......................|............|.....|..
    |     |            |       Stage 3        |            |     |
    |     |            |                      |            |     |
    |     |       (3.1)|----Commit Prepare--->|            |     |
    |     |            |                      |            |     |
    |     |            |                 (3.2)|----Mint--->|     |
    |     |            |                      |            |     |
    |     |            |<----Commit Ready-----|(3.3)       |     |
    |     |            |                      |            |     |
    |     |<---Burn----|(3.4)                 |            |     |
    |     |            |                      |            |     |
    |     |       (3.5)|-----Commit Final---->|            |     |
    |     |            |                      |            |     |
    |     |            |                 (3.6)|---Assign-->|     |
    |     |            |                      |            |     |
    |     |            |<-----ACK Final-------|(3.7)       |     |
    |     |            |                      |            |     |
    |     |            |                      |            |     |
    |     |<--Record---|(3.8)                 |            |     |
    |     |            |                      |            |     |
    |     |       (3.9)|--Transfer Complete-->|            |     |
  ..|.....|............|......................|............|.....|..
                            Figure 2
~~~

# Identity and Asset Verification Stage (Stage 0)

{: #satp-Stage0-section}

Prior to commencing the asset transfer from the sender gateway to the recipient gateway,
both gateways must perform several verification steps.
The types of information required by both the sender and recipient are use-case dependent and asset-type dependent.

The verifications include, but are not limited to, the following:

- Verification of the gateway signature public key: The sender gateway and recipient gateway MUST validate their respective signature public keys that will later be used to sign assertions and claims. This may include validating the X.509 certificates of these keys.

- Gateway owner verification:
  This is the verification of the identity (e.g., LEI) of the owners of the gateways.


- Originator and beneficiary identity verification:
  This is the identity and public key of the entity (originator)
  in the origin network seeking to transfer the asset to
  another entity (beneficiary) in the destination network.

These are considered out of scope in the current specification,
and are assumed to have been successfully completed prior to
the commencement of the transfer initiation flow.
The reader is directed to {{ARCH}} for further discussion regarding Stage-0.

# Transfer Initiation Stage (Stage 1)

{: #satp-stage1-section}

This section describes the transfer initiation stage, where the sender gateway and the recipient gateway prepare for the start of the asset transfer.

The sender gateway proposes the set of transfer parameters and asset-related artifacts for the transfer to the recipient gateway. These are contained in the Transfer Initiation Claim.

If the recipient gateway accepts the proposal, it returns a signed receipt message for the proposal indicating it agrees to proceed to the next stage. If the recipient gateway rejects any parameters or artifacts in the proposal, it can provide a counteroffer to the sender gateway by responding with a proposal reject message carrying alternative parameters.


## Transfer Initialization Claim

{: #satp-stage1-init-claim}
This is a set of artifacts pertaining to the asset that
must be agreed upon between the sender gateway and the recipient gateway.

The format of the identity fields in this message, unless otherwise stated, is a JSON string.

The Transfer Initialization Claim consists of the following:

- digitalAssetId REQUIRED: This is the globally unique identifier for the digital asset located in the origin network.

- assetProfileId REQUIRED: This is the globally unique identifier for the asset-profile definition (document) on which the digital asset was issued.

- networkLockType REQUIRED: The default locking mechanism used for an asset. These can be (i) TIME_LOCK, (ii) HASH_LOCK, (iii) HASH_TIME_LOCK.

- assetLockExpirationTime OPTIONAL: The duration of time (in seconds) for an asset lock to expire in the network, if it is a HASH_TIME_LOCK or a TIME_LOCK.

- verifiedOriginatorEntityId REQUIRED: This is the identity data of the originator entity (person or organization) in the origin network. This information MUST be verified by the sender gateway.

- verifiedBeneficiaryEntityId REQUIRED: This is the identity data of the beneficiary entity (person or organization) in the destination network. This information MUST be verified by the recipient gateway.

- originatorPublicKey REQUIRED: This is the public key of the asset owner (originator) in the origin network or system.

- beneficiaryPublicKey REQUIRED: This is the public key of the beneficiary in the destination network.

- senderGatewaySignaturePublicKey REQUIRED: This is the public key of the key-pair used by the sender gateway to sign assertions and receipts.

- recipientGatewaySignaturePublicKey REQUIRED: This is the public key of the key-pair used by the recipient gateway to sign assertions and receipts.

- senderGatewayId REQUIRED: This is the identifier of the sender gateway.

- recipientGatewayId REQUIRED: This is the identifier of the recipient gateway.

- senderGatewayNetworkId REQUIRED: This is the identifier of the origin network or system behind the sender gateway.

- recipientGatewayNetworkId REQUIRED: This is the identifier of the destination network or system behind the recipient gateway.

- senderGatewayDeviceIdentityPublicKey OPTIONAL: The device public key of the sender gateway.

- recipientGatewayDeviceIdentityPublicKey OPTIONAL: The device public key of the recipient gateway.

- senderGatewayOwnerId OPTIONAL: This is the identity information of the owner or operator of the sender gateway.

- recipientGatewayOwnerId OPTIONAL: This is the identity information of the owner or operator of the recipient gateway.

Here is an example representation in JSON format (with the public keys in JWK being replaced with hexadecimal for brevity):

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "digitalAssetId": "2c949e3c-5edb-4a2c-9ef4-20de64b9960d",
  "assetProfileId": "38561",
  "networkLockType": "HASH_TIME_LOCK",
  "assetLockExpirationTime": 120,
  "verifiedOriginatorEntityId": "CN=Alice, OU=Example Org Unit, \
    O=Example, L=New York, C=US",
  "verifiedBeneficiaryEntityId": "CN=Bob, OU=Case Org Unit, O=Case, \
    L=San Francisco, C=US",
  "originatorPublicKey": "0304b9f34d3898b27f85b3d88fa069a879abe1...",
  "beneficiaryPublicKey": "02a7bc058e1c6f3a79601d046069c9b6d0cb8...",
  "senderGatewaySignaturePublicKey": "02a7bc058e1c6f3a79601d0460...",
  "recipientGatewaySignaturePublicKey": "0243b12ada6515ada3bf99a...",
  "senderGatewayId": "GW1",
  "recipientGatewayId": "GW2",
  "senderGatewayNetworkId": "1",
  "recipientGatewayNetworkId": "43114",
  "senderGatewayDeviceIdentityPublicKey": "0245785e34b4a7b457d...",
  "recipientGatewayDeviceIdentityPublicKey": "03763f0bc48ff154...",
  "senderGatewayOwnerId": "CN=GatewayOps, OU=GatewayOps Systems,\
    O=GatewayOps LTD, L=Austin, C=US",
  "recipientGatewayOwnerId": "CN=BridgeSolutions, \
    OU=BridgeSolutions Engineering, O=BridgeSolutions LTD, \
    L=Austin, C=US"
}
~~~

## Conveyance of Gateway and Network Capabilities

{: #satp-stage1-conveyance}

This is the set of parameters pertaining to the origin network and the destination network, and the technical capabilities supported by the peer gateways.

Some network-specific parameters regarding the origin network may be relevant for a recipient gateway to evaluate its ability to process the proposed transfer.
For example, if the duration of the lock-time (networkLockExpirationTime) in the origin network is too short, a recipient gateway at the destination network may decline to proceed.

The gateway capabilities list is as follows:

- gatewayDefaultSignatureAlgorithm REQUIRED: The default digital signature algorithm (algorithm-id)  used by a gateway to sign claims. See section {{<satp-message-signatures}}.


- gatewaySupportedSignatureAlgorithms OPTIONAL: The list of other digital signature algorithms (algorithm-id) supported by a gateway to sign claims, as a list of strings.
  See section {{<satp-message-signatures}}.

- networkLockType REQUIRED: The default locking mechanism used by a network. The values allowed are "TIME_LOCK", "HASH_LOCK", "HASH_TIME_LOCK". Future updates to this specification may define new values, and implementations not supporting a value or not understanding a value for this field MUST return an appropriate error and cease the negotiation. Note that the networkLockType may be different between networks, as the locking mechanism is local to the network (see section {{<lock-mechanism}}).

- networkLockExpirationTime OPTIONAL: The duration of time (in seconds) for an asset lock to expire in the network, if it is a HASH_TIME_LOCK or a TIME_LOCK.

Here is an example representation in JSON format:

~~~ json
{
  "gatewayDefaultSignatureAlgorithm": "ML-DSA-44",
  "gatewaySupportedSignatureAlgorithms": ["ML-DSA-44", "Ed25519"],
  "networkLockType": "HASH_TIME_LOCK",
  "networkLockExpirationTime": 120
}
~~~


## Transfer Proposal Message

{: #satp-stage1-init-transfer-proposal}

The purpose of this message is for the sender gateway to initiate an asset transfer session with the recipient gateway.

The sender gateway transmits a proposal message that carries the claim related to the asset to be transferred. This message MUST be signed by the sender gateway.

This message is sent from the sender gateway to the Transfer Initialization endpoint at the recipient gateway.

The parameters of this message consist of the following:

- version REQUIRED: SATP protocol Version, as a string "major.minor"; see section {{<satp-protocol-version}}.

- messageType REQUIRED: urn:ietf:params:satp:core:msgtype:transfer-proposal-msg.

- sessionId REQUIRED: A unique identifier chosen by the sender gateway to identify the current session.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- transferInitClaimFormat REQUIRED: The default JSON format described in section {{<satp-stage1-init-claim}} is denoted as "TRANSFER_INIT_CLAIM_FORMAT_1".

- transferInitClaim REQUIRED: The set of artifacts and parameters as the basis for the current transfer. See {{<satp-stage1-init-claim}}.

- gatewayAndNetworkCapabilities REQUIRED: The set of origin gateway and network parameters reported by the sender gateway to the recipient gateway.
  JSON structure; see {{<satp-stage1-conveyance}}.

Here is an example of the message request body (with the public keys in JWK being replaced with hexadecimal for brevity):

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "version": "1.0",
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    transfer-proposal-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "transferInitClaimFormat": "TRANSFER_INIT_CLAIM_FORMAT_1",
  "transferInitClaim": {
    "digitalAssetId": "2c949e3c-5edb-4a2c-9ef4-20de64b9960d",
    "assetProfileId": "38561",
    "networkLockType": "HASH_TIME_LOCK",
    "assetLockExpirationTime": 120,
    "verifiedOriginatorEntityId": "CN=Alice, OU=Example Org Unit, \
      O=Example, L=New York, C=US",
    "verifiedBeneficiaryEntityId": "CN=Bob, OU=Case Org Unit, \
      O=Case, L=San Francisco, C=US",
    "originatorPublicKey": "0304b9f34d3898b27f85b3d88fa069a879ab...",
    "beneficiaryPublicKey": "02a7bc058e1c6f3a79601d046069c9b6d0c...",
    "senderGatewaySignaturePublicKey": "02a7bc058e1c6f3a79601d04...",
    "recipientGatewaySignaturePublicKey": "0243b12ada6515ada3bf9...",
    "senderGatewayId": "GW1",
    "recipientGatewayId": "GW2",
    "senderGatewayNetworkId": "1",
    "recipientGatewayNetworkId": "43114",
    "senderGatewayDeviceIdentityPublicKey": "0245785e34b4a7b457d...",
    "recipientGatewayDeviceIdentityPublicKey": "03763f0bc48ff154...",
    "senderGatewayOwnerId": "CN=GatewayOps, OU=GatewayOps Systems,\
      O=GatewayOps LTD, L=Austin, C=US",
    "recipientGatewayOwnerId": "CN=BridgeSolutions, \
      OU=BridgeSolutions       Engineering, O=BridgeSolutions LTD, \
      L=Austin, C=US"
  },
  "gatewayAndNetworkCapabilities": {
      "gatewayDefaultSignatureAlgorithm": "ML-DSA-44",
      "gatewaySupportedSignatureAlgorithms": ["ML-DSA-44","Ed25519"],
      "networkLockType": "HASH_TIME_LOCK",
      "networkLockExpirationTime": 120
  }
}
~~~

## Transfer Proposal Receipt Message

{: #satp-stage1-init-receipt}

The purpose of this message is for the recipient gateway to indicate explicit
acceptance of the parameters in the claim part of the transfer proposal message.

The message MUST be signed by the recipient gateway.

The message is sent from the recipient gateway to the Transfer Proposal endpoint at the sender gateway, as a separate http POST.

The parameters of this message consist of the following:

- version REQUIRED: SATP protocol Version, as a string "major.minor"; see section {{<satp-protocol-version}}.

- messageType REQUIRED: urn:ietf:params:satp:core:msgtype:proposal-receipt-msg.

- sessionId REQUIRED: A unique identifier chosen by the sender gateway to identify the current session.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- hashTransferInitClaim REQUIRED: Hash of the Transfer Initialization Claim received in the Transfer Proposal Message.

- timestamp REQUIRED: timestamp referring to when the Initialization Request Message was received.

Here is an example of the message request body (with abbreviated key and digest strings):

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "version": "1.0",
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    proposal-receipt-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashTransferInitClaim": "154dfaf0406038641e7e59509febf41d42ad...",
  "timestamp": "2024-10-03T12:02+00Z"
}
~~~

## Reject Message

{: #satp-stage1-init-reject}

The purpose of this message is for the recipient gateway to indicate explicit
rejection of the previous message received from the sender gateway.

This message can be sent as a separate http POST at any time in the session
and is taken to mean an immediate termination of the session.


The recipient gateway MUST include error details using the Problem Details format defined in {{RFC9457}}
(see section {{<satp-protocol-errors-section}}).

The message MUST be signed by the recipient gateway.



## Transfer Commence Message

{: #satp-transfer-commence-sec}
The purpose of this message is for the sender gateway to signal to
the recipient gateway that the sender gateway is ready to start the transfer of the
digital asset. This message MUST be signed by the sender gateway.

The sender gateway sends this message as a response to the Transfer Proposal Receipt Message previously
received from the recipient gateway.

This message is sent by the sender gateway to the Transfer Commence endpoint at the recipient gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: MUST be the value urn:ietf:params:satp:core:msgtype:transfer-commence-msg.

- sessionId REQUIRED: A unique identifier chosen earlier by the sender gateway in the Initialization Request Message.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- hashTransferInitClaim REQUIRED: Hash of the Transfer Initialization Claim in the Transfer Proposal message.

- hashPrevMessage REQUIRED.  The cryptographic hash of the last message, in this case the
  Transfer Proposal Receipt message. See section {{<satp-message-signatures}}.

For example, the sender gateway sends the following request  (with abbreviated key and digest strings):

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    transfer-commence-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashTransferInitClaim": "154dfaf0406038641e7e59509febf41d9d...",
  "hashPrevMessage": "0b0aecc2680e0d8a86bece6b54c454fba6..."
}
~~~

{: #transfer-commence-sec-example}

## Commence Response Message (ACK-Commence)

{: #satp-transfer-commence-resp-sec}
The purpose of this message is for the recipient gateway to indicate agreement
to proceed with the asset transfer, based on the artifacts
found in the previous Transfer Proposal Message.

This message is sent by the recipient gateway to the Transfer Commence endpoint at the sender gateway, as a separate http POST.

The message MUST be signed by the recipient gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: urn:ietf:params:satp:core:msgtype:ack-commence-msg

- sessionId REQUIRED: A unique identifier chosen earlier by the sender gateway in the Initialization Request Message.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message, in this case the Transfer Commence Message. See section {{<satp-message-signatures}}.

An example of a success response could be as follows  (with abbreviated key and digest strings):

~~~ json
{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    ack-commence-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashPrevMessage": "dd5a61a26fc8f5d72e5ca6052c2a1fca1613115e..."
}
~~~

# Lock Assertion Stage (Stage 2)

{: #satp-stage2-section}

The messages in this stage pertain to the sender gateway providing
the recipient gateway with a signed assertion that the asset in the origin network
has been locked or disabled and is under the control of the sender gateway.


## Lock Assertion Message

{: #satp-lock-assertion-message-sec}

The purpose of this message is for the sender gateway to the Lock Assertion endpoint at the recipient gateway
to convey a signed claim declaring that the asset in
question has been locked or escrowed by the sender gateway in the origin
network (e.g., to prevent double-spending).

The format of the claim is dependent on the network or system
of the sender gateway and is outside the scope of this specification.
See section {{<assertion-claims}}.

The message MUST be signed by the sender gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: urn:ietf:params:satp:core:msgtype:lock-assert-msg.

- sessionId REQUIRED: A unique identifier chosen earlier by the sender gateway in the Initialization Request Message.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- lockAssertionClaimFormat REQUIRED. The default format described in section {{<assertion-claims}} is denoted as "LOCK_ASSERTION_CLAIM_FORMAT_1".

- lockAssertionClaim REQUIRED: The lock assertion claim or statement by the sender gateway (see section {{<assertion-claims}}).

- lockAssertionExpiration OPTIONAL. The expiration date and time {{DATETIME}} of the lock or escrow upon the asset on the origin network.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message. See section {{<satp-message-signatures}}.

Example:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:lock-assert-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "lockAssertionClaimFormat": "LOCK_ASSERTION_CLAIM_FORMAT_1",
  "lockAssertionClaim": {
      "gatewayIdentifier": "87e04e71-bba2-4363-933c-262f42ec07a0",
      "gatewayStaticAddress": "https://satpgateways.xmploper.com\
        /d7506c78f906c",
      "assetNetworkIdentifier": 1234567,
      "assetTokenAddress": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3...",
      "lockStartTime": "2026-11-23T23:59:59Z",
      "lockDuration": 60,
      "timestamp": "2026-11-22T23:59:59Z"
  },
  "lockAssertionExpiration": "2024-12-23T23:59:59.999Z",
  "hashPrevMessage": "b2c3e916703c4ee4494f45bcf52414a2c3edfe54..."
}
~~~

## Lock Assertion Receipt Message

{: #satp-lock-assertion-receipt-section}
The purpose of this message is for the recipient gateway
to indicate acceptance of the claim in the lock-assertion message
delivered by the sender gateway in the previous message.

This message is sent from the recipient gateway to the Assertion Receipt endpoint
at the sender gateway, as a separate http POST.

The message MUST be signed by the recipient gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: urn:ietf:params:satp:core:msgtype:assertion-receipt-msg.

- sessionId REQUIRED: A unique identifier chosen earlier by the sender gateway in the Initialization Request Message.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message. See section {{<satp-message-signatures}}.

Example:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    assertion-receipt-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashPrevMessage": "16c983122d7506c78f906c15ca1dcc7142a0fa9455..."
}
~~~

# Commitment Preparation and Finalization (Stage 3)

{: #satp-phase3-sec}
This section describes the transfer commitment agreement between the
sender gateway and the recipient gateway.

This stage must be completed within the time specified
in the lockAssertionExpiration value in the lock-assertion message.
This value is the time when the lock or escrow upon the asset will expire on the origin network.

The completion of this stage is denoted by the signed Commit-Final Acknowledgement Receipt Message
sent from the recipient gateway to the sender gateway.
If the lockAssertionExpiration timer at the sender gateway expires before the Commit-Final Acknowledgement Receipt Message
is received by the sender gateway, the sender gateway may terminate the session.

The flow follows a request-response model.
The sender gateway makes a request (POST) to the Transfer Commitment endpoint at the recipient gateway.

The sender gateway and recipient gateway may be required to sign certain messages
in order to provide standalone proof (for non-repudiation) independent of the
secure channel between the sender gateway and recipient gateway.
This proof may be required for audit verifications post-event.

## Commit Preparation Message (Commit-Prepare)

{: #satp-commit-preparation-message-sec}
The purpose of this message is for the sender gateway to indicate
its readiness to begin the commitment of the transfer.

This message is sent from the sender gateway to the Commit Prepare endpoint at the recipient gateway.

The message MUST be signed by the sender gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: It MUST be the value urn:ietf:params:satp:core:msgtype:commit-prepare-msg

- sessionId REQUIRED: A unique identifier chosen earlier by the sender gateway in the Initialization Request Message.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message. See section {{<satp-message-signatures}}.

Example:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    commit-prepare-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashPrevMessage": "399bdadc07fe0bd57c4dfdd6cc176ceeca50a5e7a3..."
}
~~~

## Commit Ready Message (Commit-Ready)

{: #satp-commit-ready-section}
The purpose of this message is for the recipient gateway to indicate to the sender gateway that:
(i) the recipient gateway has created (minted) an equivalent asset in the destination
network;
(ii) that the newly minted asset has been self-assigned to the recipient gateway;
and (iii) that the recipient gateway is ready to proceed to the next step.

This message is sent from the recipient gateway to the Commit Ready endpoint at the sender gateway, as a separate http POST.

The message MUST be signed by the recipient gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: It MUST be the value urn:ietf:params:satp:core:msgtype:commit-ready-msg.

- sessionId REQUIRED: A unique identifier chosen earlier by sender gateway in the Initialization Request Message.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message. See section {{<satp-message-signatures}}.

- mintAssertionClaimFormat REQUIRED. The default format described in section {{<assertion-claims}} is denoted as "MINT_ASSERTION_CLAIM_FORMAT_1".

- mintAssertionClaim REQUIRED: The mint assertion claim or statement by the recipient gateway (see section {{<assertion-claims}}).

Example:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    commit-ready-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashPrevMessage": "8dcc8dc4e6c2c979474b42d24d3747ce4607a92637...",
  "mintAssertionClaimFormat": "MINT_ASSERTION_CLAIM_FORMAT_1",
  "mintAssertionClaim": {
      "gatewayIdentifier": "34def123-cdg1-7863-d345-a45e873c14f3",
      "gatewayStaticAddress": "https://satpgateways.remoteoper.com\
        /D4a2e9Eb",
      "assetNetworkIdentifier": 777888999,
      "assetTokenAddress": "0x7f3a9c2e5b1d4086a2c4e8f19b3d5a7c6e...",
      "mintTime": "2026-11-22T23:59:59Z",
      "timestamp": "2026-11-23T23:59:59Z"
  }
}
~~~

## Commit Final Assertion Message (Commit-Final)

{: #satp-commit-final-message-section}

The purpose of this message is for the sender gateway to indicate to the recipient gateway
that the sender gateway has completed the extinguishment (burn)
of the asset in the origin network.

The message MUST contain a standalone claim related
to the extinguishment of the asset by the sender gateway.
The standalone claim MUST be signed by the sender gateway.

This message is sent from the sender gateway to the Commit Final Assertion endpoint at the recipient gateway.

The message MUST be signed by the sender gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: It MUST be the value urn:ietf:params:satp:core:msgtype:commit-final-msg.

- sessionId REQUIRED: A unique identifier chosen earlier by the sender gateway in the Initialization Request Message.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message. See section {{<satp-message-signatures}}.

- burnAssertionClaimFormat REQUIRED. The default format described in section {{<assertion-claims}} is denoted as "BURN_ASSERTION_CLAIM_FORMAT_1".

- burnAssertionClaim REQUIRED: The burn assertion claim or statement by the sender gateway (see section {{<assertion-claims}}).

Example:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    commit-final-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashPrevMessage": "b92f13007216c58f2b51a8621599c3aef6527b02...",
  "burnAssertionClaimFormat": "BURN_ASSERTION_CLAIM_FORMAT_1",
  "burnAssertionClaim": {
      "gatewayIdentifier": "87e04e71-bba2-4363-933c-262f42ec07a0",
      "gatewayStaticAddress": "https://satpgateways.xmploper.com\
        /d7506c78f906c",
      "assetNetworkIdentifier": 1234567,
      "assetTokenAddress": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3...",
      "burnTime": "2026-11-22T23:59:59Z",
      "timestamp": "2026-11-23T23:59:59Z"
  }
}
~~~


## Commit-Final Acknowledgement Receipt Message (ACK-Final-Receipt)

{: #satp--final-ack-section}
The purpose of this message is to indicate to the sender gateway that the recipient gateway has
completed the assignment of the newly minted asset to
the intended beneficiary at the destination network.

This message is sent from the recipient gateway to the Commit Final Receipt endpoint at the sender gateway, as a separate http POST.

The message MUST be signed by the recipient gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: It MUST be the value urn:ietf:params:satp:core:msgtype:ack-commit-final-msg.

- sessionId REQUIRED: A unique identifier chosen earlier by sender gateway in the Initialization Request Message.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message. See section {{<satp-message-signatures}}.

- assignmentAssertionClaimFormat REQUIRED. The default format described in section {{<assertion-claims}} is denoted as "ASSIGNMENT_ASSERTION_CLAIM_FORMAT_1".

- assignmentAssertionClaim REQUIRED: The claim or statement by the recipient gateway that the asset has been assigned by the recipient
  gateway to the intended beneficiary (see section {{<assertion-claims}}).

Example:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    ack-commit-final-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashPrevMessage": "9c8f07c22ccf6888fc0306fee0799325efb87dfd53...",
  "assignmentAssertionClaimFormat": \
    "ASSIGNMENT_ASSERTION_CLAIM_FORMAT_1",
  "assignmentAssertionClaim": {
      "gatewayIdentifier": "87e04e71-bba2-4363-933c-262f42ec07a0",
      "gatewayStaticAddress": "https://satpgateways.remoteoper.com\
        /D4a2e9Eb",
      "assetNetworkIdentifier": 777888999,
      "assetTokenAddress": "0x7f3a9c2e5b1d4086a2c4e8f19b3d5a7c6e...",
      "beneficiaryAddress": "0x02f136a1624ea426b1b5b8cbcb09b90b3...",
      "assignmentTime": "2026-11-20T23:59:59Z",
      "timestamp": "2026-11-22T23:59:59Z"
  }
}
~~~

## Transfer Complete Message

{: #satp-transfer-complete-message-section}

The purpose of this message is for the sender gateway to indicate to the recipient gateway that
the asset transfer session (identified by sessionId)
has been completed and no further messages are to be
expected from the sender gateway regarding this transfer instance.

The message closes the first message of Stage 2 (Transfer Commence Message).

This message is sent from the sender gateway to the Transfer Complete endpoint at the recipient gateway.

The message MUST be signed by the sender gateway.

The parameters of this message consist of the following:

- messageType REQUIRED: It MUST be the value urn:ietf:params:satp:core:msgtype:commit-transfer-complete-msg.

- sessionId REQUIRED: A unique identifier chosen earlier by the sender gateway in the Initialization Request Message.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer.

- tlsUniqueSession OPTIONAL: Channel binding unique session key material, base64 encoded. See section {{<tls-channel-binding}}.

- hashPrevMessage REQUIRED. The cryptographic hash of the last message.

- hashTransferCommence REQUIRED: The hash of the Transfer Commence message at the start of Stage 2.

Example:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:\
    commit-transfer-complete-msg",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "tlsUniqueSession": "Sovek_fCDVGmKeS4MBHH-oLZED5k-JGyxeAyGpfUvI8",
  "hashPrevMessage": "9c8f07c22ccf6888fc0306fee0799325efb87dfd5...",
  "hashTransferCommence": "4ba76c69265f4215b4e2d2f24fe56e708512..."
}
~~~

## Error Message

{: #satp-error-msg-payloads}

The purpose of this message is for either the sender or the recipient gateway to indicate to its peer that an error has occurred within the transfer protocol flow.

The default action upon receiving an error message is the immediate termination of the session.

The error message format and parameters are described in section {{<satp-protocol-errors-section}}.

## Session Abort Message

{: #satp-session-abort-msg-section}

The purpose of this message is to indicate that one of the peer gateways has decided not to proceed with the session. No further messages will be delivered after the abort message.

- messageType REQUIRED: It MUST be the value urn:ietf:params:satp:core:msgtype:session-abort-msg.

- sessionId REQUIRED: This is the current session in which the abort occurs.

The effect of session aborts on the state of the asset is discussed below.


## SATP Session Resumption

{: #satp-session-resume-section}

Session recovery and resumption are not supported in the current version of the SATP protocol.
These may be addressed in a future version of SATP, or be defined in a separate specification.

The reader interested in this topic is directed to [BELC] for further discussion.


# Error Messages

{: #satp-error-messages}

SATP distinguishes between session termination initiated by the user at the application layer and session termination caused by errors at the SATP protocol layer.

A gateway can transmit an error message at any point in the SATP protocol flow to its peer gateway.

The default action to be taken by the transmitting gateway is to terminate the session immediately.

Error messages at the SATP protocol layer are distinct from timeouts (caused by various reasons, such as network failures or gateway crashes).

## Session Termination Notification

{: #satp-session-termination-notification}

Session closure initiated at the application layer is not considered to be an error at the SATP protocol layer.

The message type used for application-initiated session termination: session-abort-msg.

The message type used to indicate protocol errors: error-msg.

A gateway can transmit the session abort message at any point in the SATP protocol flow. The gateway will send no further messages.

Any data received after the session termination message MUST be ignored.

## Connection Errors

{: #satp-errors-connection-section}

Errors may occur at the connection layer, independent of the flows at the SATP layer and errors there. TLS error codes should be reported up to the gateway level.

(a) connectionError: There is an error in the TLS session establishment

(b) badCertificate: The gateway TLS certificate was corrupt, contained signatures that did not verify correctly, etc.  (Some common TLS level errors: unsupported_certificate, certificate_revoked, certificate_expired, certificate_unknown, unknown_ca).

Connection errors resulting in the timeout of the session MUST result in the termination of the transfer session.

The gateway experiencing the timeout SHOULD attempt to send a Session Abort Message (see section {{<satp-session-abort-msg-section}}.

In the case of a transfer session termination, gateways SHOULD release their local computing resources and release asset-locks in their respective networks.

## SATP Protocol Errors

{: #satp-protocol-errors-section}

The errors at the SATP level pertain to protocol flow and the information carried within each message. These are enumerated in {{error-code-table}}.

Many of the errors due to invalid identifiers (e.g., invalid transferContextId, invalid digitalAssetId) may arise within
the execution of the SATP protocol because these identifiers depart from those agreed upon in the Transfer Initialization Claim in the transfer proposal message.
The gateways MUST verify the validity of these identifiers during the set-up stage (Stage-0), which is beyond the scope of the current specification.
See section {{<satp-Stage0-section}} on the Identity and Asset Verification Stage.

SATP error messages MUST be encoded as Problem Details objects as defined in {{RFC9457}}, with content type `application/problem+json`. The `type` field of the Problem Details object MUST be set to a URN of the form `urn:ietf:params:satp:core:error:<code>`, where `<code>` is the error code from the error code table in section {{<error-code-table}}. The `status` field MUST match the HTTP status of the response carrying the error and MUST be consistent with the HTTP Status column in the table below.

Error messages are not signed, and there is no channel binding, so signature and channel binding issues can always be reported.

The parameters of error messages consist of the following:

- messageType REQUIRED: urn:ietf:params:satp:core:msgtype:error-msg

- type REQUIRED: A URI reference identifying the error type causing the rejection, as defined in {{RFC9457}}. MUST be a URN of the form
`urn:ietf:params:satp:core:error:<code>` where `<code>` is the error code from the SATP error code table (see section {{<error-code-table}}).

- status REQUIRED: The HTTP status code for this error as an integer, as defined in {{RFC9457}}. MUST match the HTTP response status and be consistent with the HTTP Status column of the protocol error codes (see section {{<error-code-table}}).

- title REQUIRED: A short, human-readable summary of the error type, as defined in {{RFC9457}}. SHOULD correspond to the Description
column of the protocol error codes (see section {{<error-code-table}}).

- detail OPTIONAL: A human-readable explanation specific to this occurrence of the error, as defined in {{RFC9457}}.

- version REQUIRED: SATP protocol Version, as a string "major.minor"; see section {{<satp-protocol-version}}.

This should assist in diagnosing problems when different versions of the standard are used.

- sessionId REQUIRED: A unique identifier chosen by the sender gateway to identify the current session.

- transferContextId REQUIRED: A unique identifier used to identify the current transfer session at the application layer. Note that the transferContextId is always included, whereas the instance defined in {{RFC9457}} is optional, but if supplied, MUST also contain the transferContextId. The transferContextId is used in all messages, whereas instance is specific to error messages.

- instance OPTIONAL: A URI reference identifying the specific occurrence of the error, as defined in {{RFC9457}}. If supplied, it MUST contain the transferContextId.

- prevMsgType OPTIONAL: The message type of the previous SATP message that triggered the error. This is a SATP-specific extension field (see {{RFC9457}}).

- hashPrevMessage REQUIRED: The cryptographic hash of the last message that caused the rejection to occur. See section {{<satp-message-signatures}}.

- timestamp REQUIRED: timestamp of this message.


Here is an example of the error message body:

~~~ json
NOTE: '\' line wrapping per RFC 8792

{
  "messageType": "urn:ietf:params:satp:core:msgtype:error-msg",
  "type": "urn:ietf:params:satp:core:error:err_1.1.11",
  "status": 422,
  "title": "invalid digitalAssetId",
  "version": "1.0",
  "sessionId": "d66a567c-11f2-4729-a0e9-17ce1faf47c1",
  "transferContextId": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "instance": "89e04e71-bba2-4363-933c-262f42ec07a0",
  "prevMsgType": "urn:ietf:params:satp:core:msgtype:\
    transfer-proposal-msg",
  "hashPrevMessage": "154dfaf0406038641e7e59509febf41d9d5d80f36...",
  "timestamp": "2024-10-03T12:02+00Z"
}
~~~


## Protocol Error Codes

{: #error-code-table}

The table below defines the error codes used in SATP protocol messages. The error codes are not registered with IANA and are defined solely
in this document.

Many of the errors due to invalid identifiers (e.g., invalid transferContextId, invalid digitalAssetId) may arise within
the execution of the SATP protocol because these identifiers depart from those agreed upon in the Transfer Initialization Claim in the transfer proposal message.
The gateways MUST verify the validity of these identifiers during the set-up stage (Stage-0), which is beyond the scope of the current specification.
See section {{<satp-Stage0-section}}{: format="counter"} on the Identity and Asset Verification Stage.

In the following table, each entry consists of:

- Code: The enumeration string (e.g., err_3.3.1)
- Category: The protocol stage or message type (e.g., Commit Ready errors)
- Type: The error type (e.g., badly formed message)
- Description: A brief description (e.g., mismatch transferContextId)
- HTTP Status: The HTTP status code {{RFC9110}} associated with this error

| Code         | Category                        | Type                  | Description                                  | HTTP Status |
|--------------|----------------------------------|-----------------------|----------------------------------------------|-------------|
| err_0.1.1 | General errors | badly formed message | invalid message type | 400 |
| err_0.1.2 | General errors | authorization error | insufficient permissions | 403 |
| err_0.1.3 | General errors | badly formed message | bad signature | 422 |
| err_0.1.4 | General errors | badly formed message | mismatched channel binding | 422 |
| err_0.1.5 | General errors | badly formed message | channel binding required | 403 |
| err_1.1.1 | Transfer Proposal/Receipt errors | badly formed message | invalid transferContextId | 422 |
| err_1.1.2 | Transfer Proposal/Receipt errors | badly formed message | invalid sessionId | 422 |
| err_1.1.3 | Transfer Proposal/Receipt errors | badly formed message | incorrect transferInitClaimFormat | 422 |
| err_1.1.4 | Transfer Proposal/Receipt errors | badly formed message | incompatible protocol version | 426 |
| err_1.1.11 | Transfer Proposal/Receipt errors | badly formed claim | invalid digitalAssetId | 422 |
| err_1.1.12 | Transfer Proposal/Receipt errors | badly formed claim | invalid assetProfileId | 422 |
| err_1.1.13 | Transfer Proposal/Receipt errors | badly formed claim | invalid verifiedOriginatorEntityId | 422 |
| err_1.1.14 | Transfer Proposal/Receipt errors | badly formed claim | invalid verifiedBeneficiaryEntityId | 422 |
| err_1.1.15 | Transfer Proposal/Receipt errors | badly formed claim | invalid originatorPublicKey | 422 |
| err_1.1.16 | Transfer Proposal/Receipt errors | badly formed claim | invalid beneficiaryPublicKey | 422 |
| err_1.1.17 | Transfer Proposal/Receipt errors | badly formed claim | invalid senderGatewaySignaturePublicKey | 422 |
| err_1.1.18 | Transfer Proposal/Receipt errors | badly formed claim | invalid recipientGatewaySignaturePublicKey | 422 |
| err_1.1.19 | Transfer Proposal/Receipt errors | badly formed claim | invalid senderGatewayId | 422 |
| err_1.1.20 | Transfer Proposal/Receipt errors | badly formed claim | invalid recipientGatewayId | 422 |
| err_1.1.31 | Transfer Proposal/Receipt errors | badly formed parameter | unsupported gatewayDefaultSignatureAlgorithm | 415 |
| err_1.1.32 | Transfer Proposal/Receipt errors | badly formed parameter | unsupported networkLockType | 415 |
| err_1.1.33 | Transfer Proposal/Receipt errors | badly formed parameter | unsupported networkLockExpirationTime | 415 |
| err_1.1.34 | Transfer Proposal/Receipt errors | badly formed parameter | unsupported gatewayLoggingProfile | 415 |
| err_1.1.35 | Transfer Proposal/Receipt errors | badly formed parameter | unsupported gatewayAccessControlProfile | 415 |
| err_1.2.1 | Transfer Proposal/Receipt errors | badly formed message | mismatch transferContextId | 404 |
| err_1.2.2 | Transfer Proposal/Receipt errors | badly formed message | mismatch sessionId | 404 |
| err_1.2.3 | Transfer Proposal/Receipt errors | badly formed message | mismatch hashTransferInitClaim | 404 |
| err_1.3.1 | Transfer Commence errors | badly formed message | mismatch transferContextId | 404 |
| err_1.3.2 | Transfer Commence errors | badly formed message | mismatch sessionId | 404 |
| err_1.3.3 | Transfer Commence errors | badly formed message | mismatch hashTransferInitClaim | 404 |
| err_1.3.4 | Transfer Commence errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_1.4.1 | ACK Commence errors | badly formed message | mismatch transferContextId | 404 |
| err_1.4.2 | ACK Commence errors | badly formed message | mismatch sessionId | 404 |
| err_1.4.3 | ACK Commence errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_2.2.1 | Lock Assertion errors | badly formed message | mismatch transferContextId | 404 |
| err_2.2.2 | Lock Assertion errors | badly formed message | mismatch sessionId | 404 |
| err_2.2.3 | Lock Assertion errors | badly formed message | unsupported lockAssertionClaimFormat | 415 |
| err_2.2.4 | Lock Assertion errors | badly formed message | unsupported lockAssertionExpiration | 415 |
| err_2.2.5 | Lock Assertion errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_2.2.7 | Lock Assertion errors | semantic error | asset not found | 404 |
| err_2.2.8 | Lock Assertion errors | semantic error | asset already locked | 409 |
| err_2.2.9 | Lock Assertion errors | semantic error | asset lock expired | 410 |
| err_2.4.1 | Lock Assertion Receipt errors | badly formed message | mismatch transferContextId | 404 |
| err_2.4.2 | Lock Assertion Receipt errors | badly formed message | mismatch sessionId | 404 |
| err_2.4.3 | Lock Assertion Receipt errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_3.1.1 | Commit Preparation errors | badly formed message | mismatch transferContextId | 404 |
| err_3.1.2 | Commit Preparation errors | badly formed message | mismatch sessionId | 404 |
| err_3.1.3 | Commit Preparation errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_3.3.1 | Commit Ready errors | badly formed message | mismatch transferContextId | 404 |
| err_3.3.2 | Commit Ready errors | badly formed message | mismatch sessionId | 404 |
| err_3.3.3 | Commit Ready errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_3.3.4 | Commit Ready errors | badly formed message | unsupported mintAssertionClaimFormat | 415 |
| err_3.5.1 | Commit Final Assertion errors | badly formed message | mismatch transferContextId | 404 |
| err_3.5.2 | Commit Final Assertion errors | badly formed message | mismatch sessionId | 404 |
| err_3.5.3 | Commit Final Assertion errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_3.5.4 | Commit Final Assertion errors | badly formed message | unsupported burnAssertionClaimFormat | 415 |
| err_3.7.1 | Commit Final Ack Receipt errors | badly formed message | mismatch transferContextId | 404 |
| err_3.7.2 | Commit Final Ack Receipt errors | badly formed message | mismatch sessionId | 404 |
| err_3.7.3 | Commit Final Ack Receipt errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_3.7.4 | Commit Final Ack Receipt errors | badly formed message | unsupported assignmentAssertionClaimFormat | 415 |
| err_3.9.1 | Transfer Complete errors | badly formed message | mismatch transferContextId | 404 |
| err_3.9.2 | Transfer Complete errors | badly formed message | mismatch sessionId | 404 |
| err_3.9.3 | Transfer Complete errors | badly formed message | mismatch hashPrevMessage | 404 |
| err_3.9.4 | Transfer Complete errors | badly formed message | mismatch hashTransferCommence | 404 |

## Effectiveness of Session Aborts

{: #satp-abort-effectiveness-section}

The effectiveness of a session-abort message on the state of the asset depends on where the abort message occurs in the SATP protocol flow in Figure 2.

Note that a session-abort message may be lost and never be received by the peer gateway. Gateways can crash prior to receiving an abort message.

If gateway G2 transmits a session-abort message after gateway G1 performs a lock (msgtype:lock-assert-msg) on the asset in network NW1, the gateway G1 can always unlock the asset and restore its state.

If either gateway G1 or gateway G2 transmits a session-abort message after gateway G1 sends a lock-assert message (msgtype:lock-assert-msg) but before G2 sends the commit ready message (msgtype:commit-ready-msg), gateway G1 can always unlock the asset and restore its state in network NW1.

Similarly, if either gateway G1 or gateway G2 transmits a session-abort message immediately after gateway G1 sends a commit-prepare message (msgtype:commit-prepare-msg) but before G2 sends the commit ready message (msgtype:commit-ready-msg), the gateway G2 can always reverse the changes made by G2 to NW2 (i.e., reverse the assignment-to-self of the minted asset).

However, an abort message (occurring in either direction) after gateway G1 transmits the commit final message (msgtype:commit-final-msg) will not be effective. This is because G1 has already burned the asset in NW1 and G2 has already minted the asset in NW2 and has legally agreed to assign the asset to the appropriate beneficiary in NW2.

In general, the termination of sessions or aborts occurring before the sender gateway G1 disables (burns) the asset in NW1 (in flow 3.4 in Figure 2) will incur a minimal cost in terms of computing resources or fees on the part of both gateways G1 and G2.


# Security Consideration

{: #satp-Security-Consideration-section}

Gateways may be of interest to attackers because they enable the transfer of digital assets across networks and therefore are an important function in the digital economy.

- Disruptions in transfers and denial of service: Disruptions to a transfer session may cause not only resource waste (e.g., CPU usage), but in some cases may result in financial loss on the part of the gateway operator (e.g., fees charged by the network). Denial-of-service attacks by third parties against a run of the protocol may result in the termination of the current run (e.g., timeouts at the SATP layer) and the need for new attempts to be conducted.

- Dishonest gateways: The SATP protocol requires gateways to sign messages related to the transfer layer, not only to provide message source authentication and integrity but also to maintain honesty on the part of the gateways. Gateway operators may take on legal and financial liabilities in certain jurisdictions by digitally signing messages. Dishonest gateways may intentionally delay the delivery of certain messages or intentionally fail (abort) the protocol run at certain crucial points [ARCH].

  Two such crucial points in the message flows are the following: (i) the commit-final-msg, where the sender G1 asserts it has extinguished (burned)
the asset in the origin network, and (ii) the ack-prepare-msg where the recipient gateway G2 asserts it is ready to proceed with the final commitment. If gateway G1 intentionally drops the commit-final-msg (commit-final) such that gateway G2 times out, then G2 may suffer financial loss due to rollback costs in network NW2. Similarly, if G2 intentionally drops the ack-prepare-msg to signal that it is ready to proceed with the commitment (commit-ready), then gateway G1 may time out and terminate the protocol run, causing resource waste at G1. Operators of gateways should utilize relevant tools to detect possible dishonest behavior of certain gateways, and choose to have their gateways peer with other reliable gateways.

- Protection of gateway keys: It is crucial to protect the cryptographic keys utilized by gateways. This includes keys for secure session establishment and keys utilized for signing SATP messages. Loss of gateway keys may incur financial loss on the part of the gateway operator. Gateway implementations should consider using tamper-resistant hardware to store and manage the keys required for gateway operations.

- Gateway identification: Mechanisms MUST be utilized to provide unique identifiers to gateway implementations to ensure global uniqueness and reachability. Existing identification mechanisms such as X.509 certificates [RFC5280] and Verifiable Credentials [W3CVC] may be applied for gateway identification.

- Identification of networks: There needs to be a mechanism for gateways to declare or disclose the asset networks they currently serve. Combined with strong gateway identification, this allows remote gateways to quickly locate suitable gateways to peer with for the purposes of asset transfers.


# IANA Consideration

{: #satp-iana-consideration}


The following requests are being made to IANA.


## URN Registration

URN:   Request to be assigned by IANA.

Common Name:    urn:ietf:params:satp

Registrant Contact: IESG

Description: The secure asset transfer protocol (SATP) requires message types, error codes, and parameters to be defined within a unique
namespace to prevent collision.

This specification will use the sub namespace urn:ietf:params:satp:core.

Messages types (section {{<satp-message-types}}) will use the namespace urn:ietf:params:satp:core:msgtype, whereas error codes (section {{<error-code-table}})
will use the namespace urn:ietf:params:satp:core:error.

## Internet Media Type registration

This specification defines a new Structured Syntax Suffix media type ( see [RFC6838], section 4.2.8):

- Type name: `application/satp+json`

- Suffix:  `+json`

- References: This document

- Encoding considerations:  Same as [RFC8259]

- Interoperability considerations:  None

- Fragment identifier considerations:  Same as [RFC8259]

- Security considerations:  see section {{<satp-Security-Consideration-section}} of this document

- Contact: SATP WG, sat@ietf.org

- Change controller:  IESG


# Acknowledgements

{: #satp-core-contributors}

The authors would like to thank the following people for their input and support:

Andre Augusto,
Denis Avrilionis,
Peter Chunchi Liu,
Anthony Culligan,
David Dong,
Claire Facer,
Joel Halpern,
Wes Hardaker,
Ionuț Mihalcea,
David Millman,
Krishnasuri Narayanam,
Andy Newton,
Anais Ofranc,
Lucas Pardue,
Luke Riley,
John Robotham,
Kyle Rose,
Orie Steele,
Yaron Scheffer,
Peter Somogyvari,
Henry Thompson,
Weijia Zhang.
