# Twin review against the standards

Reviewed by the B lead (Opus 5.5), 20 Dec 2026, at the revision of this file's commit. Each
twin was read against the cited text; where the twin narrows the standard, the narrowing is the
profile's and is listed. Astra's plan review (B-R1 finding 16) and conformance review (B-R2 finding 21) independently
checked every fixed octet of the encoder and found none wrong; the OpenSSL differential
(`tests/offline_chain.py`) reproduces every TBS and the CRI octet for octet. (The differential
compares emitted bytes, so it checks the executable; a twin-only edit is caught by the writers'
proofs instead.)

## `der/specs/Der.antt` (X.690, 02/2021)

| Twin | Standard | Note |
|---|---|---|
| `len_octets` | §8.1.3.3–8.1.3.5, §10.1 (minimal definite form) | lengths below 65,536 only (every object ≤ 8,192) |
| `read_len` refuses `0x80`, `0x83`+, `0x81 n` with n < 128, `0x82 0 n` | §8.1.3.6 (indefinite), §10.1 | `0xFF` (§8.1.3.5 c) is refused as part of `0x83`+ |
| `small_tag` refuses low five bits 31 | §8.1.2.4 (high tag number) | it accepts tag `0x00` (end-of-contents in BER); every reader then requires a specific tag, so no `0x00` TLV is ever accepted (W-der's note) |
| `int_pos` | §8.3.2, §8.3.3 (minimal two's complement) | positive values only; Astra's boundary table (127, 128, 255, 256, 32,768) is the KAT set |
| `bits0` | §8.6.2.2 | unused-bits octet 0 for keys and signatures (RFC 9881 §4) |

## `time/specs/Time.antt` (RFC 5280 §4.1.2.5.1)

`utc` writes `YYMMDDHHMMSSZ`, seconds present, `Z`; `parse_utc` reads YY ≥ 50 as 19YY and
YY < 50 as 20YY, then refuses years before 1970 (POSIX seconds cannot represent them; D-X3) and
times from 2050 (the profile). The calendar is Hinnant's civil-from-days. Kernel evaluation proves
`days (civil z) ≡ z` and the calendar bounds for every day 1970–2049 (`time/lemmas/Dates.antt`);
the known answers (`time/lemmas/Kats.antt`) were checked independently against Python's
`calendar.timegm` for the listed times only (corrected after B-R2 finding 19).

## `dns/specs/Dns.antt` (INTERFACES.md §0; PROFILE.md "DNS names"; RFC 1034 §3.5, RFC 1123 §2.1, RFC 9525 §6)

Transcribes `specs.dns.Canonical` rule by rule; `from_wire` lower-cases A–Z only (RFC 9525 §6
compares case-insensitively; no other folding). **Refinement:** proved equal to the shared
crate's twin on every input (`dns/lemmas/Shared.antt`: `canonical-agree`, `from_wire-agree`).

## `spec/specs/X509.antt` (RFC 5280 §4.1, §4.2.1; RFC 9881; RFC 7093)

Field order §4.1; version v3 `a0 03 02 01 02`; AlgorithmIdentifiers with parameters absent (RFC
9881 §2); SPKI raw key in the BIT STRING (RFC 9881 §4); Name with one RDN of one commonName,
UTF8String (§4.1.2.4, §4.1.2.6); empty subject with critical SAN (§4.2.1.6); basicConstraints
(§4.2.1.9) with DEFAULT FALSE omitted (X.690 §11.5); keyUsage named bits with trailing zeros
removed (X.690 §11.2.2); EKU serverAuth (§4.2.1.12); SKI method 2 of RFC 7093 §2 over the raw
key; AKI keyIdentifier only (§4.2.1.1); SKI and AKI never critical. `ski` is `unfoldable` so that
tactics do not expand SHA-384.

## `spec/specs/Envelope.antt`, `Decode.antt`, `Csr.antt`

Certificate (RFC 5280 §4.1.1) and CertificationRequest (RFC 2986 §4.2) envelopes; the outer
algorithm must equal the TBS's (§4.1.1.2). The decoder accepts the generic model of PLAN.md §4.3
(serials 1–20 octets, any profile Name, key identifiers by any method) and refuses unknown
extensions, critical or not (the validator implements no extension it does not require). The CSR
twin has one attribute, `extensionRequest` (RFC 2985 §5.4.2), holding one SAN.

## `spec/specs/Path.antt` (INTERFACES.md I2 `specs.path.Valid`; PROFILE.md "Path validation"; RFC 9525)

Extension sets as sets (no duplicates; count and presence); EKU contains serverAuth; exactly one
dNSName compared after `from_wire`; byte-equal Name links; AKI = SKI; inclusive validity. Refusal
kinds are ordered as agreed for W0-D2-1 (`docs/REVIEWS.md`). The intermediate's AKI is not
compared with the anchor (I2 does not require it; Astra B-R1 finding 17). PROFILE.md's path
validation does not require it either, nor does RFC 5280 §6.1; the roadmap round's analysis of
adding it, and which chains it would refuse (OpenSSL's default SHA-1 identifiers, if compared
with RFC 7093 method 2 of the anchor key), is in `docs/HANDOFF.md`.
