# FlowShift FPGA design for one Alveo U55C

**Build one OpenNIC image with two hardware endpoints.** The sender serves the workload and transforms what it sends. The receiver requests the workload, restores the original bytes and verifies them. Both endpoints run the same FlowShift planner on what they transmit. Each side runs its own TLS engine and TCP/IP stack. Each endpoint's paced frames go straight to the other endpoint inside the FPGA, and a hardware shaper holds each direction to 100 Mb/s. No QSFP cable or optical module is used: the optical modules overheated the card. Change workloads and policies through registers between runs.

**Status.** Every endpoint module exists and is tested in simulation: the planner, merge unit, framer, decoder, packer, TLS 1.3 record layer, socket adapter, TCP/IP stack, shaper, taps, workload source, SHA-256 and session controller, joined by `fs_endpoint`; the box (`fs_core`: registers, run controller, HBM preload and both endpoints) runs a whole session from the host's register writes. Two complete endpoints run a whole session in simulation (`sim/tb_endpoints.sv`): ARP, TCP, the TLS handshake, HELLO and READY, a generated file or a 4K stream read from an HBM model, END, RESULT and the close. They recover every byte, in `IDENTITY` and `FLOW_SHIFT`, with the real exported policies time-scaled to a shorter simulated epoch. The planner matches the golden model decision for decision; each module meets 250 MHz out of context, more than the 225 MHz box clock needs. The full U55C image builds, but no build has met timing yet (Physical implementation). The host tool (`tools/host.py`) encodes the streams, computes reference digests and runs a configuration on the card, but has not yet met a card. FlowShift's planner sees only what crosses the application–TCP boundary; the frame taps only count. The hardware follows the simulation's FlowShift v3 (policy banks, volume dummies in runs), with placeholder policy banks until the real profiles arrive. No on-card result is claimed.

[Configurations](#test-configurations) · [Architecture](#end-to-end-architecture) · [Sender](#sender-pipeline) · [Policy](#policy-execution) · [Planner hardware](#planner-hardware) · [Receiver](#protected-records-and-receiver) · [Hardware](#hardware-interfaces-and-memory) · [Code](#code-structure) · [Work items](#prioritized-work-for-the-single-image)

## Reference algorithm

FlowShift is FlowShift v3, the Plan–Act–Verify morphing of [`src/obfuscators/flowshift.py`](../src/obfuscators/flowshift.py) (commit `2c73fbb`). The planner reproduces `Morph.apply`; the policies are the banks `policy_search` fits and `policy_store` saves (`.venv/bin/flowshift-fit --dataset vnat --link-mbps 100`). Where this document and that file disagree, the file wins, except for the [deviations a live endpoint cannot avoid](#deviations-a-live-endpoint-cannot-avoid).

The hardware first followed the earlier `packmorph.Morph`. v3 differs from it in two ways the port carries: each class has a **bank** of up to `bank_size` policies, of which a flow draws one, so each run loads one policy of the bank (`tools/host.py` picks it); and the volume rule's dummies leave in **runs** of `burst` per direction, each run from a random tick of the epoch and its dummies `spacing` apart (`Morph._schedule`). Sizing, credit, the gap rule and the volume rule's shortfall are unchanged.

The FlowShift Operations, Causal Cost Cap and Optimization sections of [journal.tex](../TMS_Journal/journal.tex) still describe the earlier interval and template-replay design: variants a1–a6, a cap of `E0 + βW` and policy `a5`. Do not implement them. The journal's Overview describes the current algorithm.

## Test configurations

The tests use two VNAT source classes, File Transfer and Streaming, in six configurations ([spec/workloads.yaml](spec/workloads.yaml)). Run each one in `IDENTITY` and `FLOW_SHIFT`. Both directions of the link are shaped to 100 Mb/s.

| ID | Source class | Workload | Bytes | `IDENTITY` duration |
| --- | --- | --- | ---: | ---: |
| F2 | File Transfer | Generated file | 2,000,000,000 | about 173 s |
| F5 | File Transfer | Generated file | 5,000,000,000 | about 433 s |
| F10 | File Transfer | Generated file | 10,000,000,000 | about 865 s |
| S5 | Streaming | 4K MPEG-TS, 5 min | about 0.76 GB | 300 s plus drain |
| S10 | Streaming | 4K MPEG-TS, 10 min | about 1.53 GB | 600 s plus drain |
| S30 | Streaming | 4K MPEG-TS, 30 min | about 4.59 GB | 1,800 s plus drain |

File durations assume full 1,422-byte chunks in 1,500-byte IP packets, charged as 1,538-byte frames by the shaper, which gives 92.5 Mb/s of goodput. Streams are 3840 × 2160 H.264 at a constant 20 Mb/s (the encoder's filler included) with 128 kb/s AAC audio, in a multiplex without null packets, which a stream sent over TCP would not carry: 20.38 Mb/s measured. `tools/host.py media` encodes them with ffmpeg, from its 4K test pattern unless a source video is given; the encoding is an assumption to confirm. Streams are paced by their timestamps, so the link only bounds their bursts. File transfers are link-limited, so every added byte lengthens their completion time.

## Decisions that simplify the implementation

| Decision | Work saved or risk addressed | How to check it |
| --- | --- | --- |
| Use the same framer, TLS, TCP and measurement logic for every mode | Eliminates separate baseline and transformed builds | Switch modes between runs with the same bitstream hash |
| Plan with descriptors and read each stored payload once | Avoids copying a record for each padding, fragmenting or scheduling decision | Count buffer writes, reads and stalls per accepted chunk |
| Send one DATA record per chunk and fragment it across TCP segments | An extra piece costs one TCP/IP header, as in the simulation; restoration stays one record per chunk | Segment sizes at egress equal the planned sizes |
| Write each planned segment to the TCP engine separately, with `TCP_NODELAY` | Built that way, FNS sends every accepted write as exactly one segment of that length: it never merges writes, applies Nagle or splits at the MSS (`tx_engine.cpp`). Planned sizes need no further gating | No payload-bearing frame differs from its planned size, except retransmissions |
| Load one class's library entry, not a policy bank | The planner holds 84 words of tables, with no HBM lookups | Every decision matches the golden model |
| Let the planner emit one descriptor stream in tick order | No separate arbiter between DATA and dummies | The descriptor ticks never decrease |
| Run the TLS 1.3 handshake on the host, as TLS offload NICs do, and only the record layer in hardware | No SHA-256, HMAC or handshake parser in the fabric. The host chooses the PSK and both hello randoms, so every handshake byte is known before the run | `tools/tls13.py interop` against OpenSSL in both roles; the endpoint accepts the peer's flights only on an exact match |
| Authenticate into a private buffer and release only verified bytes | Prevents unverified data reaching the sink | Corrupt a tag and require zero output for that record |
| Shape each egress port to 100 Mb/s in hardware, as a virtual-clock link | One repeatable link rate for all six configurations, without an external switch; frames leave as the simulation's FIFO link sends them | Each frame starts exactly when the previous one would have finished on the 100 Mb/s wire |
| Register wide links and distribute resets locally | Reduces long routes and high fanout at the box clock | Compare post-route slack, failing paths and occupancy by region |

Application chunking happens before FlowShift. The socket adapter decides segment boundaries, so TCP neither merges nor splits planned packets except when it retransmits.

## End-to-end architecture

```text
                             Host workstation
         Library export, 4K encoding, preload, start and results
                               │ PCIe BAR2
┌────────────────────────────── Alveo U55C ──────────────────────────────┐
│         OpenNIC control registers → run controller → counters          │
│         HBM stream source           Latched run configuration          │
│                                                                        │
│       RECEIVER  10.10.0.1                    SENDER  10.10.0.2         │
│        opens TCP and TLS                      listens on 9443          │
│   Sink or optional HBM writer          File generator or TS replay     │
│                 ↑                                    ↓                 │
│      Recovered SHA-256 tap                  Source SHA-256 tap         │
│                 ↑                                    ↓                 │
│   FlowShift decoder + planner         FlowShift planner + encoder      │
│                 ↕                                    ↕                 │
│          TLS 1.3 client                       TLS 1.3 server           │
│                 ↕                                    ↕                 │
│        FNS socket adapter                   FNS socket adapter         │
│          TCP, IPv4, ARP                       TCP, IPv4, ARP           │
│                 ↕                                    ↕                 │
│          Shaper, frame tap                    Shaper, frame tap        │
│                 └────── 100 Mb/s link in fabric ─────┘                 │
└────────────────────────────────────────────────────────────────────────┘
```

**The link between the endpoints is inside the FPGA.** Each shaper's paced frames enter the other endpoint's TCP/IP stack directly; the CMACs and QSFP cages carry nothing. The shaper already models the 100 Mb/s Ethernet link the experiment measures: it charges each frame its wire bytes, including FCS, preamble and inter-frame gap, and starts it only when the virtual link is free. A 100 Gb/s MAC, PHY and cable would add nothing to frame sizes, order or timing at 100 Mb/s. The link is lossless, as the cable was. A passive copper (DAC) cable draws almost no power; with one, a later image could route the same paced frames through CMAC 0 and CMAC 1 instead, using the shaper's OpenNIC `tuser` fields.

**The data source is the endpoint that accepts the connection.** The simulation calls the side that sent a flow's first packet direction 0. In the VNAT training windows, Streaming carries 96% of its bytes in direction 1, and File Transfer carries about half in each direction. A source on the connecting side would push video through direction-0 size bins that the Streaming profile hardly uses. So the receiver opens TCP and TLS and the sender transmits in direction 1. Direction 0 carries the receiver's control records, ACKs and dummies.

**FlowShift lives entirely between the application and TCP.** Its inputs are only what crosses that boundary: the application's chunks, its own records and the peer's records. The TCP engine's own segments (pure ACKs, SYN, FIN, retransmissions) never reach the planner. The frame taps below TCP count every segment for the results, and nothing else. The shaper is not part of FlowShift: it is the emulated 100 Mb/s link, acting the same in every mode, below TCP as a cable would be.

**The FlowShift boundary is application plaintext immediately above TLS.** The planner never edits TCP sequence numbers, checksums or Ethernet frames. The only application payload path between endpoints is the in-fabric link. Use distinct TCP state, retransmission stores, TLS keys by direction and application buffers. The receiver returns its result over TLS. The host reads a copy of the outcome for reporting.

The host runs the simulation's offline fit (`flowshift-fit`), exports the class's policy bank, encodes the 4K media and provisions one run. Every live decision, timer, byte transfer and integrity check runs in hardware. Host packets reach the box only as preload frames, before START. A stream's slots are preloaded into HBM through the OpenNIC netdev: QDMA H2C frames with a private EtherType, each carrying an HBM address and up to 1 KiB of data, which `fs_preload` writes as one burst. This needs no DMA IP beyond the shell's. No host intervention is required per record.

### Modes

Use a single protected record protocol. Latch the mode at ARM and reject changes while active.

| Mode | Sizing rule: pad or fragment | Gap and volume dummies |
| --- | --- | --- |
| `IDENTITY` | Off | Off |
| `SIZE_ONLY` | On | Off |
| `DUMMY_ONLY` | Off | On |
| `FLOW_SHIFT` | On | On |

No mode holds genuine records: the simulation sends every real packet when it arrives. A library entry with rate 0, a class left as it is, runs as `IDENTITY` in every mode. `IDENTITY` includes the same framing and TLS cost as the other modes. Use it to measure incremental FlowShift cost. Label any separate raw-TLS measurement explicitly. The two diagnostic modes are register presets for the same planner, and the ledger runs unchanged in them. The receiver always parses the authenticated header and needs no matching bypass switch.

## Sender pipeline

```text
Source → ingress FIFO ─┬→ source SHA-256
                       ├→ payload ring ─────────────────────────────┐
                       └→ chunk event ─┐                            │
Decoder (peer DATA) → event ───────────┼→ merge + stamp → planner → framer → TLS
Session (READY, END) → event ──────────┘        descriptors in tick order    ↓
         link ← shaper ← TCP engine ← one segment at a time
                 └→ frame taps → segment counters (measurement only)
```

The receiver uses the same path for direction 0, with no source.

### Data movement and ownership

1. The source presents a complete chunk length, chunk ID and bytes. Reserve payload and descriptor space together. Advance the source hash once on each accepted beat. A stalled hash or buffer must stall the same beat at the source.
2. Store genuine bytes in an ordered circular buffer. When a complete chunk is stored, send a CHUNK event to the planner with its length. The merge unit stamps every event with the tick at which it accepts it, so events reach the planner in tick order.
3. The planner decides and pays for each chunk's action at that tick, and plans dummies. It emits one descriptor stream in tick order: DATA with its segment sizes, or a dummy with its IP size. A dummy needs no payload allocation. The framer builds padding and dummy bytes as the record streams into TLS.
4. A DATA record leaves as `count` TCP segments of the planned sizes: the socket adapter cuts the sealed record and writes each segment to the TCP engine as one write. Every write stays within the 1,460-byte MSS, since the engine sends it whole. Never drop a paid dummy. If the link is busy it leaves late, as in the simulation's FIFO link model. Backpressure the source when its reserved capacity is exhausted.
5. Reserve a free TLS output slot and commit the descriptor and sequence together. Credit was charged when the planner decided, so a retry or stall never charges again. Once committed, keep order and content stable. Free the input region after TLS has consumed its last genuine byte. Keep the sealed slot until the TCP engine accepts its complete contents.

Start with two alternating TX slots and two RX slots per endpoint. Each 2 KiB slot holds one bounded protected application record. This allows filling, cryptography and TCP transfer to overlap. Keep handshake buffering separate. Increase depth only when measured stalls justify it.

### Workload sources

| Source | Hardware behavior |
| --- | --- |
| Generated file | Produce exactly 2, 5 or 10 × 10⁹ deterministic bytes, so no HBM is needed. Byte `k` of chunk `c` is byte `k mod 8` (little-endian) of SplitMix64(seed, `c·256 + ⌊k/8⌋`): nonconstant, keyed by offset, and two words per 16-byte beat from the planner's pipelined SplitMix64. The policy sees only sizes and times, so a stored file adds nothing. |
| 4K stream | Preload each chunk into its own 2 KiB slot in HBM: a 32-byte header with the chunk's release tick (64-bit, cycles after READY) and length (16-bit), then its bytes. One 64-beat burst of the 256-bit port reads a slot and never crosses a 4 KB boundary, and the data starts beat-aligned. The host derives release ticks from the TS timestamps. If timestamps are unavailable it writes evenly spaced ticks, and the results label that run average-rate. |

**Chunk sizes must land in size bins the source profile uses.** Make each file chunk `room` bytes (1,422), the full segments a bulk transfer sends. Its 1,500-byte packet falls in the File Transfer profile's 1,400–1,500-byte bin. Make each video chunk seven 188-byte TS packets (1,316 bytes). Its 1,394-byte packet falls in the Streaming profile's 1,200–1,400-byte bin. A 1,024-byte file chunk would make a 1,102-byte packet in a bin that File Transfer never uses, and the sizing rule would leave every such chunk unchanged. Preserve shorter final chunks. Use the same boundaries in every mode. A replay sink can hash and optionally store the recovered TS without a hardware video decoder.

The source reads at most one chunk ahead. A chunk's bytes enter the ring for the framer and the source SHA-256 together; its CHUNK event fires once the whole chunk is in the ring and its release tick has come, so the framer never waits for bytes of a chunk the planner has seen. A stream chunk that is complete only after its tick counts as late. END follows the last chunk. At 250 MHz the three stream durations take 75, 150 and 450 billion cycles, and S30 has about 3.4 million chunks. Use 64-bit time and byte counts throughout, because F5 and F10 exceed 2³² bytes.

## Policy execution

### What the offline selector exports

`flowshift-fit` reads `configs/vnat.yaml` (`epoch_ms: 50`, `bank_size: 4`) and saves each class's bank in `experiments/VNAT/obfuscators/flowshift/` (`policy_store`). `tools/policy.py export` converts every policy of the workload class's bank into one fixed-point table per direction, laid out as [spec/protocol.yaml](spec/protocol.yaml) `policy_layout`, with its credit shares `f_d` and digest, and writes `build/policy/<class>.json`. A run loads one of them; its digest is bound in HELLO. `--bank FILE` exports a given list of `Morph` entries instead of the fit, and `--placeholder SEED` random well-formed ones.

**Until the real profiles arrive, both classes use placeholder banks** (`--placeholder 1` for File Transfer, `--placeholder 2` for Streaming): four random v3 policies each, with credit rates of 5–15%, `burst` from 1 to 8, gap rules on and off, and a decoy named `placeholder`. The export marks them `"placeholder": true`, and every result they produce is labeled as such. The simulation's `Morph` runs them, so the comparison below is still a faithful check of the hardware.

| Field | Meaning | Hardware form |
| --- | --- | --- |
| `rate` | Credit earned per byte of a real packet | Folded into `earn` and `allowance` |
| `decoy` | Class imitated | Name for the report only |
| `move` | For each source cell, the probability of each goal size bin in the same direction | 7 × 7 cumulative Q0.32 thresholds |
| `share`, `expand` | Smoothed decoy cell shares; packets emitted per real packet | 7 products `share × expand`, Q16.16 |
| `profile` | Raw decoy cell shares; a cell at 0 never gets dummies | Cumulative Q0.32 thresholds and a mask |
| `low`, `high` | 10th and 90th percentile IP size of each decoy cell | 7 pairs, Q16.16 |
| `gap` | Decoy's median longest silence, or infinity | Ticks; 0 disables the rule |
| `pace` | Decoy's median byte rate | Folded into `allowance` |
| `burst` | Volume dummies per run in each direction (v3); 1 when runs are off | One word for the endpoint's direction |
| `spacing` | Ticks between a run's dummies: the decoy's 10th-percentile inter-arrival time, at most `epoch / (burst + 1)` as `Morph` caps it | One word, ticks |

Cells are (direction, size bin) with `SIZE_BINS` from `src/dataset.py`. The bins are IP lengths of 0–99, 100–199, 200–399, 400–799, 800–1,199, 1,200–1,399 and 1,400–1,500 bytes in each direction, 14 cells in all.

### Map the simulation onto two endpoints

| Simulation, `Morph.apply` | Endpoint |
| --- | --- |
| Each flow window of at most 15 s or 5,000 packets is morphed independently | Restart credit, counts, epoch grid and gap clock at the same limits, counting real packets in both directions. A register disables windows for continuous runs |
| A real packet is every captured IP packet, ACKs included | A genuine chunk of `L` bytes is one DATA record, a real packet of `s = L + 78` bytes. Transport-only frames, with no TCP payload, are not seen by the planner: they neither count as real packets nor earn credit. The taps count them for the results |
| `HEADER_BYTES = 40` per extra fragment | 40 per extra TCP segment of the record: the same rule, cost and piece sizes |
| `SYNC_BYTES = 16` per epoch with an action | 0, because every record's 16-byte header carries restoration metadata and `IDENTITY` pays for it too. `SLACK` keeps the simulation's 24, so piece counts match |
| `MTU = 1500` caps padding | `MSS + 40 = 1500`, with the TCP engine built for `MSS = 1460` |
| One planner sees both directions | Each endpoint plans the direction it transmits: the receiver direction 0, the sender direction 1 |
| One credit per flow | Each endpoint has its own ledger with share `f_d` of the earnings and allowance, `f_0 + f_1 = 1` |
| NumPy PCG64 and float64 | Counter-based SplitMix64 draws and fixed point, shared with the golden model |

Compute `f_d` offline: run `Morph` on the class's training windows whose bytes flow mainly in direction 1, as on the FPGA, at the entry's rate. Take the share of the added bytes it puts in direction `d`. Neither endpoint sees more real bytes than exist, so the two ledgers together never exceed the simulation's single credit.

### Planner cycle

An epoch lasts 50 ms, which is 11,250,000 cycles of the 225 MHz box clock. Each endpoint applies these rules to its own direction `d`. Window 0 opens at READY. Each later window opens at the first real packet after the previous one closes.

**Epoch start.** While the window is open, plan the epoch that starts now (volume rule, below), then add `allowance` to the credit and restart the gap clock.

**Sizing rule (Act).** For each genuine chunk, at its tick and in order:

1. Set `s = L + 78` and `cell = (d, bin(s))`.
2. Draw `u` and `v`. The goal bin is the number of cumulative `move[cell]` thresholds below `u`, at most 6. Set `target = round(low[goal] + v × (high[goal] − low[goal]))`.
3. If the goal bin is above the cell's bin, pad to `max(s, min(target, 1500))`. The price is the added bytes.
4. If the goal bin `g` is below it, fragment the record over TCP segments. With `p = s − 40` payload bytes, `top = EDGES[g+1] − 1 − 24 − 40` and `bottom = max(EDGES[g] − 40, 8)`, set `fewest = ceil(p / top)`, `most = min(floor(p / bottom), 8)` and `count = clamp(round_even(p / max(target − 40, 8)), fewest, max(most, fewest))`. Fragment only if `top ≥ bottom`, `fewest ≤ most` and `count ≥ 2`. Each segment carries `floor(p / count)` bytes, and the first also carries the remainder. The price is `40 × (count − 1)`.
5. Otherwise the price is 0.
6. If `0 < price ≤ credit`, charge it and apply the action. Otherwise send the chunk unchanged; there is no partial padding.
7. Then add `earn × s` to the credit, so a chunk's own bytes never pay for its own reshaping.

The ledger also earns `earn × size` for the peer's DATA records (`78 +` their valid bytes), the only other real packets the endpoint observes.

**Gap rule.** If `gap` is not 0, a fill is due `gap` after the last send in direction `d`. A send is a record or dummy at its planned tick. Draw the fill's cell from `profile` and its size uniformly in `[low, high]`. Pay for it if it fits the credit. Once a fill goes unpaid, stop fills until the next epoch. At an epoch boundary, restart from the last actual send and skip fill times already past. Fills are due only before the epoch's end, and stop when the window closes.

**Volume rule (Verify, then Plan).** At each epoch boundary, once the window has a real packet, compute `short = share × expand × n − emitted` for each own cell with `profile > 0`. Here `n` counts the real packets the planner knows of in the window so far: its own DATA records and the peer's. `emitted` counts the endpoint's segments and paid dummies in that cell. Plan `floor(short)` dummies, plus one more with probability equal to the fractional part, up to 1,024 per plan. Shuffle the planned cells and draw each size uniformly in `[low, high]`. Then pay for the longest prefix whose total fits the credit, and count each paid dummy in `emitted` at once. Schedule them as `Morph._schedule` does, in runs of `burst`: paid dummy `i` belongs to run `i / burst`; the run starts at a uniform tick of the new epoch, drawn with its first dummy; dummy `i` leaves `(i mod burst) × spacing` after it, and never after the epoch's last tick. With `burst = 1` each paid dummy gets its own uniform tick. When a window closes, make its last plan at once for the epoch after it, as the simulation does.

A dummy costs its IP size. A record cannot be smaller than 78 bytes, so send a smaller dummy as 78 bytes, which stays in the first bin.

### Credit arithmetic

Keep credit as a 64-bit unsigned count of 1/65,536 bytes. The export folds `f_d`, `rate` and `pace` into two constants for each endpoint:

```text
earn       = round(f_d × rate × 65536)                    per byte of each real packet
allowance  = round(f_d × rate × pace × 0.050 × 65536)     per epoch while the window is open
charge     = price << 16                                  padding, extra segments or dummy IP size
```

Interpolations round to nearest with ties up; the fragment count rounds half to even, as `numpy.rint` does. Charge only when the price fits, so credit never goes negative. For example, Streaming's sender earns `5692 / 65536 × 1394 ≈ 121` bytes of credit for each 1,394-byte video packet. Padding a video packet to 1,500 bytes costs 106.

### Deviations a live endpoint cannot avoid

| `flowshift.py` | Endpoint | Counter |
| --- | --- | --- |
| Reshapes every packet, ACKs included, and counts them all | Neither sees nor reshapes transport-only frames (ACK, SYN, FIN): FlowShift sits between the application and TCP, and the TCP engine builds them | Transport-only segments sent and received (`TX_TRANSPORT_ONLY`, `RX_TRANSPORT_ONLY`) |
| Has one credit for both directions | Has two ledgers split by `f_d`, with no per-packet coordination between the endpoints | Credit and charges by endpoint |
| Pays gap fills after all real packets of the epoch, from credit that includes bytes arriving later in that epoch | Pays each fill at its due tick from the credit available then | Fills paid and unpaid |
| After an unpaid fill, restarts the next epoch's chain from the last send and can date fills in the previous epoch | Skips fill times already past | Fills skipped as past |
| Knows every packet of the window, including when the window ends | Learns of the peer's records one transit later, and stops fills and allowance only when the window closes | Largest observed lag |
| Starts a flow's first window at its first packet, usually the TCP SYN | Starts it at READY, after the TCP and TLS handshakes | None |
| Allows dummies smaller than 78 bytes | Sends them as 78-byte records | Dummies raised to 78 bytes |
| Uses NumPy random numbers and float64 | Uses the shared generator and fixed point | Golden-model mismatches, which must be zero |

**Measured effect.** `tools/policy.py compare` runs the endpoint golden model and `flowshift.Morph` on the VNAT test windows whose data flows in direction 1, window `i` under policy `i mod 4` of the class's bank in both. "Hidden" is v3's nearest-neighbour judge (`policy_search.hidden`). These figures use the **placeholder banks** (below), so they measure how faithfully the endpoint carries out v3, not how well FlowShift hides:

| Class (placeholder bank) | Windows | Overhead, simulation / endpoint | L1 to the target profile, simulation / endpoint | Hidden, simulation / endpoint |
| --- | ---: | ---: | ---: | ---: |
| File Transfer (seed 1) | 219 | +7.50% / +7.44% | 1.447 / 1.435 | 69.4% / 72.1% |
| Streaming (seed 2) | 153 | +25.64% / +22.48% | 1.175 / 1.165 | 27.5% / 18.3% |

The endpoint reaches the target profile as closely as the simulation. It spends a little less where the simulation earns credit on TCP's own ACKs, which the records-only planner never sees. Earlier, against `packmorph.Morph` with ACKs counted, the gap in hiding came entirely from the simulation padding pure ACKs (Streaming 97.4% against 72.5%); padding them needs a TCP engine change (P2), which the layering rule excludes. Repeat this comparison when the real profiles replace the placeholders.

## Planner hardware

[rtl/flowshift/fs_planner.sv](rtl/flowshift/fs_planner.sv) implements the rules above for one direction; [sim/golden.py](sim/golden.py) is its bit-exact reference.

- **Events.** The merge unit, [rtl/flowshift/fs_merge.sv](rtl/flowshift/fs_merge.sv), turns event pulses into one FIFO in tick order. Each cycle with any pulse writes one bundle: the tick and which events fired. The planner pops one event at a time (`ev_pop`), a bundle's events in a fixed order: READY, CHUNK, PEER, END. Ticks stay ordered without comparisons, and END follows a CHUNK of the same cycle. The merge unit and the planner keep the golden model's two FRAME inputs (this endpoint's and the peer's transport-only segments), which the planner tests use; the endpoint drives them with nothing. Everything after the bundle holding END is dropped, and an empty FIFO shows zeros rather than a stale word. A full FIFO sets `overflow`, which invalidates the run; 256 bundles cover far more than one plan's worth of events at 100 Mb/s.
- **One item at a time, in tick order.** The next item is the earliest of: the epoch boundary, the earliest due dummy, the head event and the next gap fill. Ties go in that order, which is the simulation's stable order. A registered tournament four stages deep makes the choice. The planner takes the winner only after its inputs have been stable for six cycles, and only when `now ≥ tick + 64`, so every event stamped earlier is already queued. Any change of state, bank, output or head event restarts the count.
- **Arithmetic.** One shared 32 × 32 multiplier, one 64-bit restoring divider, and a pipelined SplitMix64 for draws. Each draw uses the counter `(d << 3 | purpose) << 56 | index`, with purposes SIZE, GAP, VCOUNT, VSHUF and VITEM. A chunk takes about 300 cycles. A plan of `N` dummies takes about `30 N` cycles; dummies due before it finishes leave when it finishes.
- **Plan banks.** Three banks of 1,024 paid dummies. A bank finds its earliest unsent dummy with a scan after each load or pop, at most 1,026 cycles. Three banks cover a closed window's last plan, the current epoch's plan and a plan made when a window closes now. A fourth plan would be dropped and counted, which the regression never sees.
- **Outputs.** DATA descriptors carry the tick, chunk number, segment count, first and other segment sizes, price and whether it was paid. Dummy descriptors carry the tick and IP size, and say whether the gap rule made them.

## Protected records and receiver

### Record contract

Use a proposed 16-byte header inside TLS. Define it once in the protocol schema and generate the RTL, HLS and Python constants from it. Use network byte order for multibyte fields, with the first wire byte in the low AXI lane.

| Byte offset | Width | Field | Meaning |
| --- | ---: | --- | --- |
| 0 | 1 | `version` | Schema version |
| 1 | 1 | `kind` | HELLO, READY, DATA, DUMMY, END or RESULT |
| 2 | 2 | `stream_id` | Workload stream, zero reserved for control |
| 4 | 4 | `run_id` | Match the active protected negotiation |
| 8 | 4 | `sequence` | Record sequence within this run |
| 12 | 2 | `valid_len` | Genuine bytes at the front of DATA |
| 14 | 2 | `body_len` | Bytes following this header, including padding |

Use one FlowShift frame per TLS application record and one DATA record per source chunk. Count sequence numbers from zero in each direction and stop before wrap. For the paired [TLS 1.3 record format](https://www.rfc-editor.org/rfc/rfc8446.html#section-5), assume AES-128-GCM, a 5-byte header, a 1-byte inner type, a 16-byte tag and no optional TLS padding. Build the TCP engine with `FNS_TCP_STACK_MSS=1460`; its data segments carry a 20-byte TCP header with no options. Then `room = 1460 − 22 − 16 = 1,422` and the largest IP packet is 1,500 bytes. Reject a workload whose source chunks exceed `room` before launch.

A full file chunk is one 1,500-byte packet. A 1,316-byte video chunk is a 1,394-byte packet. Padded toward the 1,400–1,500-byte bin, it grows by at most 106 bytes, to `room`. A 1,422-byte file chunk sent toward the 400–800-byte bin with a target of 600 has 1,460 bytes of record. Its fragment count is 3, so it leaves as segments of 528, 526 and 526 IP bytes, for a price of 80 bytes.

TLS 1.3 already binds each record to the session keys and its implicit sequence number. `run_id` and `sequence` repeat that protection as an explicit check. Dropping them, or carrying the type and padding in TLS 1.3's own record padding, would cut the per-record cost that `IDENTITY` also pays.

### Session and restoration

```text
TCP stream → TLS record buffer → verify tag → parse protected header
                                                     │
                            ┌────────────────────────┼─────────────────┐
                            ↓                        ↓                 ↓
                          DATA                     DUMMY            control
                            ↓                        ↓                 ↓
                    keep valid prefix              discard        session FSM
                            ↓
              SHA-256 + application sink; DATA size → local planner
```

Use [TLS 1.3 with an external PSK](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.9) in `psk_ke` mode (no (EC)DHE) and `TLS_AES_128_GCM_SHA256`. **The host runs the handshake and each endpoint runs the record layer**, the split TLS offload NICs use (the handshake in software, record protection in the NIC). Because the host chooses the PSK, the identity and both hello randoms per run, the handshake is fixed before the run starts. `tools/tls13.py` runs its client and its server against each other and records what each writes: ClientHello with the PSK binder (121 bytes); ServerHello plus one protected record holding EncryptedExtensions and the server Finished (125 bytes); the client Finished (58 bytes). Each endpoint gets, through write-only registers, its own flights, the flights it expects from its peer, the step order (client: send, expect, send; server: expect, send, expect) and its two application traffic keys and IVs. It sends its flights unchanged and accepts the peer's only if every byte matches, which checks the binder and both Finished MACs. The same Python client and server interoperate with OpenSSL 3.0 in both roles (`python3 tools/tls13.py interop`), so the bytes on the link are standard TLS 1.3.

After the handshake each direction has its own key, IV and 64-bit record sequence; the nonce is the IV XOR the sequence. Every FlowShift record becomes one `application_data` record with no TLS padding. Closing sends `close_notify`, and the receiver verifies the peer's. Any other alert, a handshake message after the handshake, padding, a bad header or a bad tag stops the engine with its error code (`spec/protocol.yaml` `tls.errors`). PSK-only mode assumes trusted provisioning and lacks forward secrecy. Keep keys out of profiles, traces and general HBM. Clear them on reset, success or failure.

| State | Required behavior |
| --- | --- |
| `IDLE → ARM` | Validate workload, policy-table digest, memory bounds, clocks, links, shaper rate, HBM readiness and fresh credentials. Freeze a coherent configuration. |
| `CONNECT → SECURE` | START arms the sender's listener on port 9443. After the listen acknowledgment, the receiver resolves ARP, opens TCP and completes TLS. |
| `HELLO → READY` | HELLO's body is the 64-byte run descriptor, which the host writes identically to both endpoints: configuration ID, workload length, source class, policy digest, seed, window and record limits. The run ID is in every header. The receiver compares the body byte for byte with its own descriptor (`DESCRIPTOR` on a mismatch) and replies READY, an empty record, before any DATA. |
| `RUN` | Each planner starts at READY: the receiver's when it sends READY, the sender's when it receives it, together with the source. Count, transform, authenticate and restore records. |
| `DRAIN → RESULT` | At source EOF the sender's planner gets END, which closes its window and plans the epoch after it. The sender sends those dummies and then END with original count, DATA count and source SHA-256 (48 bytes). The receiver's planner gets END in turn, and the packer flushes its last bytes into the recovered SHA-256. Once that planner has sent its planned dummies and the digest is final, the receiver returns RESULT: its independently computed count, DATA count and digest, and a status word with one bit per total that matched END's (52 bytes). |
| `CLOSE → DONE` | The sender passes only if every status bit is set and RESULT's totals equal its own. Each side sends `close_notify` once its last record is out, waits for the peer's, then closes TCP. Snapshot counters. Re-arm only after queues and session state are cleared. |
| `FAIL` | Latch the first error, run ID and record index. Block further delivery, invalidate partial results and clear secrets. Require explicit reset before retry. |

Two rules make END final. **The merge unit drops every event after the bundle holding END**, because the planner opens a new window for any real packet that arrives after one closes; without the rule, the peer's ACKs and its RESULT would make dummies after END. **The planner reports `finished`** once it has taken END, its window is closed, its plan banks are empty and its last descriptor has left. The session controller sends END or RESULT only after that, so no dummy follows the totals. Bodies are big-endian (`spec/protocol.yaml`, `session`). Any module's first error, or a control record that does not fit the state, stops the session in `FAIL` with its code.

The RX adapter must accept arbitrary TCP delivery sizes, because one record arrives in several segments. Read exactly five TLS header bytes, check the type (`application_data`), the version and the length (17 to 1,455 bytes), then decrypt the body into a private buffer and collect the tag. Retain any surplus input for the next record. A TCP notification, AXI `TLAST` or asserted input `TREADY` cannot identify a completed TLS message.

Authenticate first. Then require the exact inner length, version, active run, stream and next sequence. For DATA require `0 < valid_len ≤ body_len ≤ room` and forward only the valid prefix. For DUMMY require `valid_len = 0` and discard the entire body. Control records carry zero valid application bytes and a type-specific body. Reject unexpected control order, unknown types, sequence wrap, excess DATA, premature FIN and bad tags. Restoration needs no policy replay or epoch clock; the receiver's planner only shapes what the receiver sends.

**Completion depends on authenticated END and the recovered byte count.** Variable padding, fragments and dummy traffic make a fixed expected TCP byte count unsuitable. Allow a TCP FIN to arrive while already accepted bytes are draining. Report truncation after buffered data is exhausted if the required authenticated messages are missing.

## Hardware interfaces and memory

| Boundary | Proposed interface | Contract |
| --- | --- | --- |
| Host ↔ registers | PF0 BAR2 at `0x100000` (the OpenNIC 250 MHz box), 1 MB, 32-bit AXI-Lite; an AXI clock converter brings it from 125 MHz to the box clock | The map is `spec/protocol.yaml` `registers`: signature, version, CONTROL (RESET, START), STATUS, the run, both endpoints' addresses, keys, scripts and policy tables, and their results and counters. `tools/host.py` turns a run into its writes. Keys are write-only and cleared at RESET and when the endpoint's session ends. START starts the sender, then the receiver once the sender listens. |
| Host → HBM | Preload frames on QDMA H2C: EtherType `0x88B5`, 2 pad bytes, magic `FSPL`, address (8 bytes), length (4), data from byte 32 | One AXI4 write burst each. Other frames are counted and dropped; short or malformed ones count as errors. |
| Event sources → merge unit → planner | One-cycle pulses in; a bundle FIFO out | Session READY and END, source CHUNK (length) and decoder PEER (length). Every pulse is stamped with the cycle it fired; none can wait. The planner pops with `ev_pop`. |
| Planner → framer | Descriptor stream, `valid` and `ready` | Ticks never decrease. DATA carries segment count and sizes and the chunk's length; a dummy carries its IP size. |
| Session controller → framer | Control request (`kind`, body length), then the body as one packet | The framer takes a waiting control record before the next descriptor. |
| Source → framer | One packet per chunk, starting at lane 0 | The packet must be exactly the descriptor's length, or the framer stops with `PAYLOAD`. |
| Framer → TLS | Record metadata word, then the plaintext record | Metadata: kind, plaintext bytes, and the TCP segment plan (count, first, other). The header is one beat, so the body starts on a beat boundary. |
| Host → TLS | Write-only registers: transmit and receive key and IV, step order and lengths, and the two 512-byte flight scripts as 32-bit words | Loaded before `start`, held for the run, cleared after it. |
| TLS → decoder | Plaintext record with its plaintext length | TLS releases a record only after its tag verifies. The decoder checks every header field before any body byte leaves. |
| Decoder → sink | One packet per chunk; the packer makes a contiguous stream | A flush pulse at END releases the last bytes with `last`. |
| Application ↔ record engines | 128-bit AXI4-Stream plus descriptor FIFO | Match an AES block. Transfer only on `valid && ready`. Keep data, byte enables, length and last stable during stalls. |
| TLS ↔ socket adapter | Segment plan, then the sealed record's bytes (128-bit, consecutive); received bytes back (128-bit, each beat's bytes from lane 0) | The plan's segments must add up to the record. Received bytes pass on without waiting to fill a beat, so a record's last bytes never wait for the next record. |
| Socket adapter ↔ TCP engine | The `toe_ip` application ports: listen, open, close, notifications, read requests, transmit metadata, status and data (512-bit) | Per segment: metadata, then the status, then exactly the segment's bytes, and only after `NO_ERROR`. On `ERROR_NOSPACE` ask again after 256 cycles. Each notification becomes one read request. Struct fields are packed first field lowest, as HLS packs them. |
| Shaper → peer endpoint's stack | 512-bit AXI4-Stream at 225 MHz | The in-fabric link. Only the final beat may have a partial contiguous keep mask. |
| Frame taps → counters | One count per TCP segment of the run's connection | Measurement only: TCP segments and those without payload, sent and received (`TX_SEGMENTS`, `TX_TRANSPORT_ONLY`, `RX_SEGMENTS`, `RX_TRANSPORT_ONLY`). One tap watches the shaper output, one the peer's frames. A port of 0 matches any port, since the receiver's port is chosen when it connects. |
| TCP engine → shaper | 512-bit AXI4-Stream at 225 MHz | Virtual clock: a frame starts at the first cycle `now ≥ free_at`, then `free_at = now + 18 × (max(frame, 60) + 24)`, the frame's wire bytes including FCS, preamble and gap. The length comes from the first beat (IPv4 total length or ARP; other frames count as 1,514). Adds `tuser_size` and `tuser_dst = 1 << (6 + CMAC index)`, which only a route through the OpenNIC packet adapters would need. Backpressures the TCP engine and never drops. |
| Core ↔ HBM | One 256-bit AXI4 port at 225 MHz, through an AXI4-to-AXI3 converter (16-beat bursts) to the HBM controller's first port | The source reads 64-beat slot bursts, preload writes; the global address switch reaches the whole stack. |

Use the [ETH Zurich FPGA Network Stack](https://github.com/fpgasystems/fpga-network-stack/tree/75c32bae73f5c336b5c46c9de35ae0cb9cb7cc1c) for the TCP Offload Engine (TOE), IP and ARP. Its MSS defaults to 4,096 (`FNS_TCP_STACK_MSS`); build it with 1,460, with `FNS_TCP_STACK_NODELAY_EN=1` (the default) and the RX DDR bypass on. `fpga/fns_ip.sh` builds the five cores an endpoint uses (`toe`, `hash_table`, `ip_handler`, `mac_ip_encode`, `arp_server_subnet`) for 250 MHz, since the stack's CMake sets no clock; HLS estimates 2.9–3.6 ns. It uses 16 sessions (the session table's minimum), no window scaling (a 64 KiB window is ample at 100 Mb/s) and the receive DDR bypass. ICMP is left out. [rtl/net/fs_stack.sv](rtl/net/fs_stack.sv) composes them as `fs_tcpip` without the repository's `tcp_stack.sv`, which needs interface types from the project that normally embeds it: received frames go through `ip_handler` to ARP or the TCP engine, the engine's packets through `mac_ip_encode`, and those merge with ARP's frames. It adds the receive bypass FIFO (1,024 beats) and the transmit buffer in UltraRAM (below). Addresses enter as written; the cores take them in packet byte order. `fpga/deps.sh` fetches the stack at the pinned commit into `build/deps/fns`.

Three properties of these cores shape the endpoint:

- **The MAC/IP encoder drops a packet whose next hop is not in the ARP table, and ARP does not learn from requests it answers.** Without care the first SYN and the first SYN-ACK would be lost and wait out a retransmission timeout. So each socket adapter resolves its peer's MAC through the ARP host port before it listens or opens, and the run controller starts the receiver only after the sender reports `ready`.
- **The MAC/IP encoder decides between direct delivery and the gateway by the gateway's subnet**, not its own (`mac_ip_encode.cpp`): with a gateway outside the subnet, every packet goes to the gateway. Configure a gateway inside the subnet even though nothing routes.
- **The engine's timers count ticks of 6.4 ns** (`toe_internals.hpp`), so at 225 MHz every TCP timeout is 1.44 times shorter than its name. On the lossless in-fabric link no timeout should fire; count retransmissions anyway.
- **With `TCP_NODELAY` each accepted write is one segment** (see the socket adapter). Integrate both instances in the 250 MHz user box, on a 225 MHz clock of its own, of the [OpenNIC Shell](https://github.com/Xilinx/open-nic-shell/tree/940907fc99fc8d73dbea0028b3a23095a660a42a). Keep hardware source changes in local wrappers and versioned build patches.

The shaper sits after the TOE, so ARP, ICMP, ACKs and retransmissions share the 100 Mb/s like any link. The simulation's FCT model charges IP bytes only. Compare relative FCT overhead between modes, not absolute times.

### Host workflow

`tools/host.py` drives one run at a time on the card, through the box's registers (root: it maps PF0 BAR2 from sysfs):

1. **Media, once per stream** (`media S5|S10|S30`): ffmpeg encodes the MPEG-TS; every seven TS packets become a chunk whose release tick is the time of its last packet, interpolated between the stream's PCRs (27 MHz) and counted from the first. The chunks go into `build/media/<config>.slots` as 2 KiB slots, with their count, bytes and SHA-256 beside them.
2. **References** (`reference F2|F5|F10`): the generated file's SHA-256, computed with numpy in the source's own pattern (seconds for 10 GB).
3. **A run** (`run <config> --mode IDENTITY|FLOW_SHIFT --seed N`): fresh run ID, PSK, hello randoms and planner seeds; the policy tables `tools/policy.py export` wrote; the 64-byte descriptor (`FSD1`, configuration, mode, workload, seeds, policy digest). The host writes CONTROL RESET, preloads a stream's slots over the OpenNIC netdev (open-nic-driver must be loaded) and confirms every frame landed, writes the configuration, checks HBM calibration, writes START and polls STATUS, printing progress and the HBM temperature. It records both endpoints' flags, totals, digests, counters and the run time (from the box's cycle counter) in `build/results/`, and checks both digests against the reference.
4. **Report** (`report`): per configuration and seed, the run time and total wire bytes of `FLOW_SHIFT` against `IDENTITY`.

**Loading the card** (`fpga/load.sh`, from the earlier `load-bitstream`): JTAG programming through the card's own USB-JTAG (`0403:6011`), with the driver unloaded, the root port's fatal-error reporting masked and the card's PCIe functions removed while the link drops; then a rescan. If the root port has no ordinary memory window for the registers (after a reboot, the BIOS sizes it for the flash image), the `fpga/pci_window` kernel helper rescans with re-sized windows. The script checks the box's signature (`FSH1`) at BAR2 `0x100000`, loads `onic` (built for the running kernel) and brings its interface up: with no cable the Ethernet link is down, but the driver sets the carrier on when the interface opens, so preload frames still leave. `host.py status` then checks the clock, HBM calibration and temperature; a short `run --bytes 10000000` comes before the full configurations.

### Capacity and throughput

- **BRAM.** Store descriptors, the three plan banks, the policy table and authenticated record slots. Reserve control slots so a full application queue cannot prevent shutdown or a peer response.
- **UltraRAM.** `fs_txstore` is each engine's transmit buffer: 16 sessions × 64 KiB = 1 MiB per endpoint, 64-bit words with byte enables, 32 UltraRAMs. Addresses are the session above the 16-bit offset, at any byte; the engine splits a write that wraps. It writes a byte per cycle (1.8 Gb/s) and reads 8 bytes per 14 cycles (1.0 Gb/s, ten times the link rate), and returns one status per write command.
- **HBM.** One stack (8 GB) and one AXI port at 225 MHz, with the global address switch, hold the stream slots: S30's 3.4 million 2 KiB slots take about 7 GB. Generated files need no HBM, and the receiver's SHA-256 proves recovery without a stored copy, so the second stack stays off. Reference and APB clocks come from the box's 100 MHz. `HBM_STATUS` reports calibration, CATTRIP and the stack temperature. As the [U55C HBM guide](https://docs.amd.com/r/en-US/ug1469-alveo-u55c/HBM-Memory) requires once HBM is used, the controller's CATTRIP drives the board pin, so the card powers down if the stack overheats; `fpga/opennic.patch` routes it out of the box, because the stock shell ties the pin to 0.
- **Source ring.** Genuine records are never held, so the ring only absorbs backpressure from TLS and TCP, whose 64 KiB send window already holds about 5 ms at 100 Mb/s. It holds 2,048 beats (32 KiB) and must hold at least one whole chunk (89 beats). A larger ring would only let CHUNK events run further ahead of the link. The file generator and the stream reader stall when it is full; late stream chunks are counted.
- **Throughput target.** Every configuration runs at 100 Mb/s, 18 cycles per byte at 225 MHz. A 1,500-byte frame takes 123 µs on the link, and the socket adapter cuts segments one byte per cycle, 1.8 Gb/s, eighteen times the link rate. A 128-bit engine accepting one beat per cycle has a 28.8 Gb/s ceiling, so the shaper sets throughput. The TLS engine moves a byte per clock in each direction and waits for AES (10 clocks) and GHASH (16 clocks) once per 16-byte block, about 0.9 Gb/s. Measure the initiation interval of SHA-256 and the memory path to confirm that no engine stalls the link.

### Physical implementation

Each module, routed alone at 4 ns on the U55C part (`fpga/ooc.tcl`), stricter than the box clock's 4.44 ns:

| Module | Setup slack | Hold slack | LUTs | Registers | BRAM tiles | UltraRAM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `fs_planner` | +0.289 ns | +0.038 ns | 9,969 | 9,836 | 3 | 0 |
| `fs_merge` | +1.321 ns | +0.062 ns | 739 | 52 | 0 | 0 |
| `fs_framer` | +0.531 ns | +0.054 ns | 333 | 326 | 0 | 0 |
| `fs_restore` | +1.213 ns | +0.051 ns | 262 | 686 | 0 | 0 |
| `fs_pack` | +1.585 ns | +0.042 ns | 698 | 287 | 0 | 0 |
| `fs_source` (with SHA-256) | +0.883 ns | +0.041 ns | 1,990 | 3,108 | 8.5 | 0 |
| `fs_tls` | +0.817 ns | +0.041 ns | 3,843 | 4,169 | 12 | 0 |
| `fs_socket` | +1.217 ns | +0.044 ns | 1,071 | 2,211 | 0 | 0 |
| `fs_tcpip` | +0.217 ns | +0.009 ns | 75,261 | 127,210 | 101.5 | 32 |
| `fs_shaper` | +1.439 ns | +0.055 ns | 225 | 817 | 0 | 0 |
| `fs_tap` | +2.925 ns | +0.055 ns | 86 | 138 | 0 | 0 |

The modules of one endpoint use about 94,000 LUTs, 7% of the device; the network stack is most of it.

**The first full build missed 250 MHz** (16 Dec): WNS −1.741 ns after placement, −1.790 ns after routing, 30,634 failing endpoints in the box clock. The endpoints had spread across SLR0 and SLR1, through the shell's own area. Almost every failing path was a long route, not deep logic:

| Failing paths (of the 6,000 worst) | Cause | Fix |
| --- | --- | --- |
| ~2,400, worst −1.741 ns | The shaper's ready, combinational over a 64-bit time comparison, drove the clock enables of the TCP engine's 512-bit output registers across a die boundary (4.3 ns of routing) | A register slice (`fs_skid`) between each TCP/IP stack and its shaper; the shaper computes "link free" a cycle ahead through a register |
| ~2,000 | One reset synchronizer fanning out to both endpoints | Three register stages per endpoint (starting asserted, so every endpoint is in reset from the first cycle), then a local copy that synthesis may replicate (`max_fanout`) |
| 585 | The planner's combinational `finished` into the session controller | `finished` registered |
| ~160 | Configuration, `now` and register writes into the endpoints | Each endpoint's inputs as one bundle through three register stages (`IN_STAGES`), its status back through two (`OUT_STAGES`): the endpoint sees everything a constant three cycles late |
| 592 (shell) | QDMA paths crowded by our logic in SLR0 | The floorplan below |
| Few | HBM responses and the link between the endpoints | Register slices: two each way on the link and on the sender's HBM reads, one on each preload channel |

The fixes also put each endpoint on a die of its own, the sender in SLR1 and the receiver in SLR2.

**The second build missed it too** (17 Dec): WNS −1.060 ns, 961 failing endpoints (TNS −76 ns), most by under 0.1 ns. The box still ran on the shell's PCIe clock, whose root is at X6Y3, the top of SLR0 next to the PCIe block. A clock path from there to the receiver in SLR2 crosses two dies, and the timing model's pessimism on the part two clock regions do not share reached 0.3–0.5 ns of skew on compact paths: with no skew every sender path and three quarters of the receiver's would have passed. The rest were logic:

| Failing paths | Without skew | Cause | Fix |
| --- | ---: | --- | --- |
| ~560 in the endpoints | pass | Clock skew far from the root | The box gets its own clock and floorplan (below) |
| 15 + 8 | −1.09, −2.07 ns | The register read: one multiplexer over the whole register file, across SLR0 and SLR1; the HBM temperature read straight from the HBM's APB clock | Reads take three steps: the address, each register group's value (a flat OR, the groups are disjoint), their OR. The HBM status crosses through an XPM synchronizer |
| 91 (shell) | −0.53 ns | The QDMA's queue configuration crosses from 125 to 250 MHz without a synchronizer; it met by 0.006 ns in the stock build | It is written once by the driver: `set_max_delay -datapath_only` one 125 MHz period |
| ~120 | −0.33 ns | The planner's sizing step: a 64-bit remainder comparison, the fragment count and the next division's setup in one cycle | The rounded quotient gets a step of its own (`SZ5`, `SZ5B`) |
| 6 | −0.29 ns | SHA-256: five adders in series per round | `h + K[t] + W[t]` is summed a round early, from `g`, `K[t+1]` and `W[t+1]` |
| 20 | −0.26 ns | A link slice placed on the other die from the shaper it answers | Each link slice sits in its endpoint's pblock |
| 2 | −0.10 ns | The transmit buffer: Vivado had moved every read register into the UltraRAM cascade, leaving the column multiplexer unregistered | Three registers it may move into the cascade, then one kept in the fabric (`dont_touch`); a read takes five cycles |
| 158 | pass | HBM write ready, through the AXI3 converter, to the write slice 100 rows up | The converter and the slices facing HBM in `pb_fs_hbm`, next to port 0 |

**The box clock.** `fs_plugin` makes 225 MHz (below) from the box's 100 MHz reference with an MMCM (held in reset for 655 µs after configuration and with every box reset; the box, its host-frame FIFO and the HBM's APB reset wait for its lock, so HBM calibrates with its AXI clock running) on a clock tree of its own, rooted at X4Y9 between the endpoints (`USER_CLOCK_ROOT`). The shell's 250 MHz serves only the shell again, as in the stock build. Host frames cross into the box clock through an asynchronous XPM FIFO (16 beats), registers through the AXI clock converter, the HBM status through an XPM synchronizer; every XPM carries its own constraints, and nothing else crosses. The HBM's AXI port runs on the box clock. Implementation uses the `Performance_ExplorePostRoutePhysOpt` strategy (`fpga/opennic.patch`).

| U55C die | What it holds | Constraint (`plugin/fs_floorplan.xdc`) |
| --- | --- | --- |
| SLR0 | The shell's QDMA and PCIe; the HBM controller, its AXI3 converter and the slices facing it; preload and the host-frame FIFO | `pb_fs_hbm`: X0Y0–X2Y0 around HBM port 0 |
| SLR1 | The shell's CMS and CMAC; the middle HBM read slices | None |
| SLR2 | The sender (left half) and the receiver (right half), each with the link slices beside it, and the box clock's root between them | `pb_fs_sender` X0Y8–X3Y11, `pb_fs_receiver` X4Y8–X7Y11 |

No path inside an endpoint crosses a die boundary or reaches more than two clock-region rows from the clock root. What crosses a die goes register to register: the endpoints' inputs through three stages, the sender's HBM reads through three register slices each way, and the box reset straight from its synchronizer. `fpga/load.sh` refuses a bitstream whose routed timing report does not state that all constraints are met.

**The third build came within 0.038 ns** (17 Dec): WNS −0.038 ns, 452 failing endpoints (TNS −8.3 ns), all in the box clock. The shell's clocks, the QDMA queue configuration, the register reads and the box clock's root at X4Y9 all came out as designed. What remained was spread thin:

| Failing endpoints | Worst | Path |
| ---: | ---: | --- |
| 418 | −0.038 ns | The sender's IP handler (FNS, HLS): a state register drives the clock enable of a 1,024-bit, two-deep shift FIFO, across two clock regions |
| 8 | −0.038 ns | The box reset, from its synchronizer in SLR1 to the sender's HBM read slice in SLR2 |
| 18 | −0.036 ns | The receiver's last input stage sat in SLR1, so the die crossing and the fan-out into the TLS keys, policy table and session counters fell in one cycle |
| 5 | −0.021 ns | The sender's TCP engine (FNS, HLS): the transmit-buffer read address to the data-stitching offsets |
| 1 | −0.025 ns | The box reset to the HBM port's reset pin (recovery), across a die |
| 2 | −0.021 ns | The HBM read slices: `pb_fs_hbm` had lost its cells (below), and the middle slice sat at the bottom of SLR1, a whole die from the last |

**So the box now runs at 225 MHz**, the lowest AXI clock the HBM controller accepts (225–450 MHz; the IP refused 200 MHz, and going lower takes an undocumented IP parameter). Every configuration needs 100 Mb/s. At 225 MHz the shaper prices a byte at 18 cycles and the slowest engines (TLS and SHA-256, about 0.9 Gb/s) still have nine times the link rate. Every one of these paths gains 0.44 ns, more than ten times the worst miss, with no change to the FNS cores' HLS code, which the floorplan alone could not settle, and the fabric draws less power on this passively cooled card. A planner tick is now 4.44 ns (an epoch is 11,250,000 ticks, a window 3,375,000,000): `spec/protocol.yaml` `clock_hz` is the one source, from which `tools/gen.py`, the golden model, the policy export and `tools/host.py` take every tick and rate.

**`pb_fs_hbm` lost its cells.** Vivado made it a child of the shell's SLR0 pblock (`pblock_qdma_subsystem`), which `timing.xdc` creates after the plugin's constraints, and warned that a child specified before its parent may lose its cells to the parent: the HBM slices were placed anywhere in SLR0. `fs_floorplan.xdc` is now processed after the shell's constraints (`PROCESSING_ORDER LATE`).

## Code structure

```text
flowshiftFPGA/
├── design.md
├── spec/
│   ├── protocol.yaml              record, planner constants, events, modes, policy-table layout
│   └── workloads.yaml             the six configurations and the 4K encoding
├── tools/
│   ├── gen.py                     writes rtl/flowshift/fs_pkg.sv from spec/protocol.yaml
│   ├── policy.py                  exports a class's policy tables; compares endpoint and simulation
│   ├── tls13.py                   TLS 1.3 PSK handshake and records; each run's flights and keys; OpenSSL interop
│   └── host.py                    register writes for a run, preload frames
├── sim/
│   ├── golden.py                  endpoint golden model of the planner
│   ├── tb_planner.sv              planner testbench, vector-driven
│   ├── tb_record.sv               framer, decoder and packer testbench, self-checking
│   ├── test_planner.py            regression: golden model against RTL in xsim
│   ├── tb_net.sv                  shaper and tap testbench, self-checking
│   ├── tb_socket.sv               socket adapter testbench with a model of the FNS application interface
│   ├── tb_tcpip.sv                two endpoint stacks back to back, with the FNS cores' RTL
│   ├── tb_merge.sv                merge unit directed test: order, filtering, events after END, overflow
│   ├── tb_session.sv              sender and receiver session controllers against each other
│   ├── tb_endpoints.sv            two complete endpoints: a whole session, file or stream, IDENTITY or FLOW_SHIFT
│   ├── tb_core.sv                 the box through its registers: host writes, preload into an HBM model, a run, results
│   ├── tb_tls.sv                  two TLS engines back to back against tools/tls13.py's bytes
│   ├── tb_sha256.sv               SHA-256 against hashlib around every padding boundary
│   ├── tb_source.sv               file and stream sources with an AXI slave and a stalling framer
│   └── regress.py                 every testbench, and the planner directly and through the merge unit
├── rtl/flowshift/
│   ├── fs_pkg.sv                  generated constants
│   ├── fs_util.sv                 SplitMix64, multiplier, divider, stream FIFO
│   ├── fs_planner.sv              planner and plan banks
│   ├── fs_record.sv               framer, decoder and byte packer
│   ├── fs_merge.sv                event merge unit
│   └── fs_session.sv              session controller: HELLO, READY, END, RESULT, close
├── rtl/net/
│   ├── fs_net.sv                  link shaper and frame tap
│   ├── fs_socket.sv               socket adapter for the FNS TCP engine
│   └── fs_stack.sv                endpoint TCP/IP stack: FNS cores, receive FIFO, transmit buffer, merge
├── rtl/fs_endpoint.sv             one endpoint, either role: every module above wired together
├── rtl/app/
│   └── fs_app.sv                  SHA-256, and the workload source (file generator or HBM stream slots)
├── rtl/shell/
│   ├── fs_core.sv                 registers, run controller, preload writer, both endpoints and their link
│   └── fs_plugin.sv               the box: its 225 MHz clock, clock and AXI3 converters, HBM controller, fs_core
├── rtl/tls/
│   └── fs_tls.sv                  TLS 1.3 record layer: AES-128, GHASH, handshake replay, seal and open
├── fpga/
│   ├── ooc.tcl                    out-of-context synthesis and routing of one module
│   ├── deps.sh                    fetches the pinned network stack and OpenNIC shell into build/deps, patches the shell
│   ├── opennic.patch              the box's HBM CATTRIP output drives the board pin
│   ├── fns_ip.sh                  builds the network stack's five cores for 4 ns (250 MHz)
│   ├── build.sh                   the U55C bitstream: the shell with plugin/ (hours)
│   ├── load.sh                    programs the card over JTAG, rescans PCIe, checks the box, loads onic
│   └── pci_window/                kernel helper: rescans the root port with re-sized windows
├── plugin/                        the OpenNIC user plugin: build_box_250mhz.tcl (IPs, sources), box_250mhz/ includes
└── build/                         generated: policy tables, simulation and Vivado runs
```

Use SystemVerilog for all new hardware, AES-GCM and SHA-256 included (only the FNS cores are HLS), Python for the host, the TLS handshake and the golden models, and Tcl for the build.

| Module | Owns | Interface to the next block |
| --- | --- | --- |
| `fs_endpoint` | One endpoint of either role (`SENDER`): every module wired, the source or the recovered digest by role | Paced frames to the peer; configuration in, status out |
| `fs_source` | File generation or HBM slot reads, chunk boundaries, release ticks, the source digest | One packet per chunk to the framer; CHUNK and END events |
| `fs_sha256` | SHA-256 of a byte stream, at the source and on the receiver's recovered bytes | Digest and byte count for END and RESULT |
| `fs_merge` | Stamping event pulses, one bundle per cycle, and their fixed order; nothing after END | Events to the planner, in tick order |
| `fs_session` | Connection and TLS start, the control records and their checks, READY and END events, the verdict, closing | Control records to the framer; status for the run controller |
| `fs_planner` | Window and epoch clocks, sizing, gap and volume rules, the credit ledger and output order | One descriptor stream in tick order |
| `fs_framer` | Header serialization, payload readout, padding and dummy generation, the record sequence | One metadata word, then one plaintext record |
| `fs_tls` | Sending its handshake flights and checking the peer's; AES-128-GCM sealing and opening; sequence numbers; `close_notify` | Ciphertext to the socket or authenticated plaintext to the decoder |
| `fs_restore` | Version, kind, run, stream, sequence, length and field checks; valid-prefix extraction | Genuine bytes to `fs_pack`, peer DATA sizes to the local planner, control records to the session controller |
| `fs_pack` | Byte compaction | One contiguous stream to SHA-256 and the sink |
| `fs_tcpip` | The FNS cores of one endpoint, receive FIFO, transmit buffer, frame merge | Ethernet frames to its shaper and from the peer's shaper; the engine's application ports to `fs_socket` |
| `fs_socket` | Peer ARP resolution; listen, open and close; one engine write per planned segment, with retry on `ERROR_NOSPACE`; cutting records into segments; notifications and reads | Segment writes to the TCP engine, received bytes to TLS |
| `fs_shaper` | Virtual-clock 100 Mb/s pacing, OpenNIC `tuser` fields | Paced frames to the peer endpoint's stack |
| `fs_tap` | Recognizing the run's TCP segments on a stream | Segment counts for the results (measurement only) |

## Prioritized work for the single image

These items share one integration target. Each row has an observable acceptance condition.

| Priority | Work item | Done when | Status |
| --- | --- | --- | --- |
| P0 | Export the policies and freeze the planner contract | Both classes have tables, rate and `f_d`; the spec generates the RTL constants | Done |
| P0 | Build the endpoint golden model and compare it with the simulation | Differences in overhead and hidden share are reported | Done for FlowShift v3 with placeholder banks; repeat with the real profiles |
| P0 | Port the hardware to FlowShift v3 | Golden model and planner schedule volume dummies in runs; the export carries each bank policy with `burst` and `spacing`; the host picks a bank policy per run; the planner matches the golden model, and the golden model is measured against `flowshift.Morph` | Done with placeholder banks: the planner matches the golden model on 10 hand-made, 30 random and 12 VNAT scenarios, directly and through the merge unit, and meets 250 MHz; the golden model follows `Morph` (Measured effect). Waiting for the real profiles |
| P0 | Implement the planner | Every decision matches the golden model on hand-made, random and VNAT scenarios | Done in simulation; timing below |
| P0 | Freeze the register, descriptor, session and record contracts | Golden vectors cover header byte order, the padding and fragmentation examples, final partial records and invalid inputs | Record, descriptor, session and register contracts done in `spec/` and tested |
| P0 | Implement the session controller | Sender and receiver complete HELLO, READY, END, RESULT and the closing exchange under random delays; a different digest closes the run without a pass; a different descriptor stops the receiver; a module error stops its side with that code | Done in simulation; timing not yet built |
| P0 | Implement the framer, decoder and packer | Random runs recover every genuine byte and control record under backpressure; each corrupted header field stops the decoder with its code before any later output | Done in simulation |
| P0 | Implement the link shaper and frame tap | Frames leave unchanged and tagged; each starts exactly when the virtual link is free; each tap reports exactly its direction's segments | Done in simulation |
| P0 | Implement the event merge unit | With events entering as pulses at their ticks, the planner still matches the golden model decision for decision; a full FIFO sets `overflow` | Done in simulation |
| P0 | Implement the socket adapter | Every write matches the record's segment plan and follows an accepted request; refused requests are asked again; received bytes arrive in order; listen, open and close work | Done in simulation |
| P0 | Build the FNS cores and compose an endpoint stack | Two stacks back to back resolve ARP, connect, carry records both ways with exactly the planned segment sizes, and close | Done in simulation |
| P0 | Implement the workload source and SHA-256 | Digests match hashlib around every padding boundary; generated and stream chunks reach the framer byte for byte under backpressure; each CHUNK event fires no earlier than its release tick, and late chunks are counted exactly | Done in simulation |
| P0 | Implement TLS 1.3 | The host handshake interoperates with OpenSSL in both roles; two engines exchange records whose every byte matches the reference; a corrupted tag, header or handshake byte stops the receiver with its code and releases nothing past the last good record | Done in simulation |
| P0 | Connect two hardware endpoints through the adapters and shapers | A loopback trace proves ARP, TCP handshake, protected traffic, reverse result and final ACK. Each direction stays within 100 Mb/s. Egress segment sizes equal the planned sizes | Done in simulation for a file in `IDENTITY` and `FLOW_SHIFT` and a stream in `FLOW_SHIFT` (`tb_endpoints`, epoch shortened to 100,000 cycles); segment-size and pacing checks still to add to that testbench |
| P0 | Authenticated recovery | Only authenticated genuine bytes reach the sink | Decoder and TLS done in simulation; end to end open |
| P0 | Integrate the box into the OpenNIC shell, with HBM | The host's register writes and preload frames configure and run a session through the box's registers | Done in simulation (`tb_core`, with an HBM model); `plugin/` and `fpga/build.sh` written, the shell build not yet run |
| P0 | Close timing and validate the U55C image | All constrained clocks meet setup, hold and pulse-width requirements, with zero routing errors and no unexplained critical warnings | Open |
| P1 | Overlap source reads, record protection and transport | Per-stage stall counters show where throughput is lost. No duplicate hash updates, credit charges or TLS nonces | Open |
| P0 | Host control | Encode and slot the streams with release ticks from their PCR; reference digests of the generated files; reset, preload, configure, start, poll and record a run; report overhead and completion time | Done without a card (`tools/host.py`; `--dry-run`, and `tb_core` replays its register writes and preload frames); untested on the card |
| P1 | Run the six configurations in every mode without reprogramming | Fresh sessions complete on the same image, with correct lengths beyond 2³² bytes and matching source, receiver and reference SHA-256 values | Open |
| P2 | ACK shaping, to recover the simulation's hiding | The TCP engine sends the receiver's ACKs on planned dummy records instead of as pure ACKs, and the two ledgers share credit | Open; needs an FNS change |

### Evidence to collect

- **Correctness.** Exercise empty and short inputs, 15/16/17-byte AES boundaries, 55/56/63/64/65-byte SHA boundaries, maximum room, fragment remainders, partial HBM lines, split headers, records spread over segments, reordered or repeated sequence IDs, bad tags, early and late FIN, send-window retry, packet loss, ring wrap and byte counts past 2³².
- **Policy.** Per chunk, log the tick, goal cell, action, price and whether it was paid. Per epoch, log credit, `n`, emitted counts by cell, and planned and paid dummies. Per fill, log the due tick and outcome. Compare every entry with the golden model on the same input. Verify that stalls change no decision, and that egress segment sizes equal the planned sizes.
- **Comparison.** Pair `IDENTITY` and `FLOW_SHIFT` runs with the same input, chunking, shaper, seed and trace settings. Use fresh TLS secrets each time. Run three seeds per configuration and mode, and five seeds for file completion time.
- **Accounting.** Report original and restored bytes, framing, padding, segment and dummy counts and bytes, TLS bytes, retransmissions, per-port Ethernet bytes, queue high-water marks, deviation counters and first error. Measure `100 × (transformed_bytes − identity_bytes) / identity_bytes` at the same observation point. Also report overhead against raw TLS records, because the simulation's baseline has no per-record FlowShift header. Report modeled cost and observed traffic separately. Declare whether FCS, ACKs and handshakes are included. Never double-count the same frame at both ends of the link.
- **Release.** Archive the bitstream hash, tool and dependency revisions, timing, routing, utilization by region, CDC review, mode, policy digest and test results. Validate HBM and both digest endpoints on the card. Check size and gap distributions at Ethernet egress. Matching lengths and digests provide evidence of recovery. Privacy effectiveness requires a separate trace-based evaluation.
