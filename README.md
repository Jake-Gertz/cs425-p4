# Project 4 - Packet Capture and Analysis

- Name: Jake Dickinson
- Email: jakedickinson@u.boisestate.edu
- Class: CS425-001

A pcap parser written from scratch in C. It walks each frame down the stack
(Ethernet, then ARP or IPv4, then TCP or UDP), prints one line per frame, and
finishes with a summary of every TCP and UDP flow. No packet libraries are
used: every header field is built a byte at a time with shifts.

```
Usage: myapp [-s] <capture>

  -s         print only the flow summary
  <capture>  a pcap file of Ethernet frames
```

## Design

All of the parsing lives in `src/lab.c` and `src/lab.h`, split into three
layers. Every function that reads bytes takes a pointer and a length and never
looks past that length.

1. **The pcap reader** (`pcap_open`, `pcap_next`, `pcap_strerror`) works on a
   capture that is already in memory and hands out one record at a time. It
   picks the byte order from the magic number and reads every header field
   through small `rd_u16`/`rd_u32` helpers that shift bytes together, so the
   byte order is a decision and never an accident of the machine. It rejects a
   file shorter than the header, a pcapng file (with a message that says so),
   a wrong magic, version or link type, a record header or record data that
   runs past the end of the file, and a captured length larger than the
   original length. Length checks compare against the bytes that are left
   (`caplen > left`), so a huge length in a corrupt file cannot overflow.
2. **The header parsers** (`parse_ethernet`, `parse_arp`, `parse_ipv4`,
   `parse_tcp`, `parse_udp`) each take a pointer and a length, fill in a struct
   and return `false` when the header does not fit or is not legal. Each parser
   owns the malformed rules for its own layer, so every rule is a unit test with
   one byte array. The same layer holds the Internet checksum (`cksum_add`,
   `cksum_finish`, `ipv4_header_cksum_ok`, `transport_cksum` with the pseudo
   header) and the formatting of MAC addresses, IPv4 addresses and TCP flags.
   Nothing in this layer does I/O or allocates.
3. **Decoding and reporting** (`decode_frame`, `format_elapsed`, the
   `flow_table_*` functions, `run_report`) walks one frame down the stack with
   the parsers and produces its line. It keeps the flow table and runs a whole
   capture, writing the report to a `FILE *`. Only this layer allocates
   (the flow table) or writes output. Bytes past the IPv4 total length are
   treated as Ethernet padding and never handed to the transport parsers, and
   `len` always comes from the headers, never the frame length.

`src/main.c` only parses the command line with `getopt`, reads the file into
memory and calls `run_report`. Because nothing below it touches a file, the
tests hand the reader any bytes they like, including a file header cut off
after 7 bytes. They also check the full report by pointing `run_report` at a
`tmpfile()` and reading it back.

Two output cases are not covered by the assignment, so these are the choices
made: a TCP segment with no flags prints `[none]`, and a frame stamped earlier
than the first frame prints a negative time such as `-0.000500`.

## Testing

`make check` runs 60 Unity tests that cover every function in `lab.h`:

- both byte orders, and a file cut inside the file header, a record header and
  record data
- one byte array for each malformed case
- an IPv4 header with options
- Ethernet padding and a snaplen cut
- a checksum over an odd number of bytes and one that carries more than once
- a flow seen in both directions

The suite also runs the course captures. `malformed.pcap` must match
`malformed.txt` exactly, the big endian capture must print the same report as
the little endian one, `truncated.pcap` must stop with exit status 2 after 12
frames, and `snaplen.pcap` must give the same flows as the full capture.
`make report` shows 100% line coverage of `src/lab.c`, and `make leak` and
`make leak-test` are clean under AddressSanitizer.

## Wireshark

### Flows

Our summary next to Wireshark's Statistics -> Conversations window (TCP and
UDP tabs) for `day-in-the-life.pcap`:

| Flow | Our packets | Our bytes | Wireshark packets | Wireshark bytes |
| --- | --- | --- | --- | --- |
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 | 164 | 2 | 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 | 4403 | 13 | 4 kB* |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 | 82 | 1 | 82 |

\* Wireshark rounds this total to "4 kB". It shows the A -> B direction
exactly as 7 packets and 479 bytes. The 6 frames in the other direction
(11, 14, 15, 16, 18 and 21) have lengths 66 + 60 + 1514 + 710 + 1514 + 60 =
3924 in Wireshark's Length column, and 479 + 3924 = 4403.

### Disagreements

Wireshark and our parser agreed everywhere, so no parser bugs had to be fixed.
I compared:

- **Flows:** every packet and byte count in the table above.
- **Checksums:** with TCP and UDP checksum validation on, Wireshark flags only
  frame 15 ("Checksum: 0xf96c incorrect, should be 0xf56c"), the same frame we
  print with `cksum=bad`. Every other TCP and UDP frame passes in both.
- **Sequence numbers:** with relative sequence numbers off, Wireshark's raw
  Seq and Ack match ours on every frame, for example frame 10
  (seq=3127851020), frame 11 (seq=2215467233 ack=3127851021) and frame 15
  (seq=2215467234 ack=3127851098).
- **Times and lengths:** the time column matches our six-decimal times, and
  Wireshark's TCP and UDP `Len` values match ours, including `Len=0` for the
  padded 60 byte frames 14 and 21.
- **`snaplen.pcap` frame 15:** Wireshark reports "1514 bytes on wire, 96 bytes
  captured" and "Packet size limited during capture". Its TCP header still says
  Len 1460, which matches our `len=1460 cksum=partial`: the length comes from
  the headers, and the checksum cannot be checked without the missing bytes.

Some differences are only in what Wireshark shows by default, not real
disagreements:

- **Relative sequence numbers:** Wireshark shows frame 15 as Seq=1 Ack=78 until
  relative sequence numbers are turned off.
- **Scaled window:** Wireshark's Win column shows the scaled window, for
  example Win=64256 for frame 12 and 268800 for frame 14. The assignment asks
  for the raw field, so we print 502 and 1050. Wireshark's own packet details
  for frame 15 confirm this: "Window: 1050" and "[Calculated window size:
  268800]" with a scaling factor of 256, which the SYNs set up in frames 10
  and 11 (WS=128 and WS=256).
- **Red row for frame 23:** Wireshark colors this row red because of its
  low-TTL coloring rule (TTL 1), not because of a checksum error.

### Questions

**Why do the first DHCP messages come from 0.0.0.0 and go to
255.255.255.255?** In frames 1 and 3 (DHCP Discover and Request) the laptop has
no IP address yet, so it can only use 0.0.0.0 as the source. It also does not
know where the DHCP server is, so it broadcasts to 255.255.255.255 from client
port 68 to server port 67. The server's answers in frames 2 and 4 come from
68.85.2.1 and are also broadcast, because the laptop cannot receive unicast at
an address it does not have yet.

**The ARP request is 42 bytes and the reply is 60. Why?** An ARP packet is 28
bytes, and with the 14 byte Ethernet header that makes 42. The capture was
taken on the laptop. The request (frame 6) is a frame the laptop sent, and it
was captured before the network card padded it. The reply (frame 7) is a frame
the laptop received, so it arrived already padded to the 60 byte Ethernet
minimum (64 on the wire with the 4 byte FCS, which is not captured). Our parser
ignores those 18 bytes of padding.

**Which frame has a bad checksum, and what did TCP do about it?** Frame 15, the
first 1460 byte segment of the HTTP response (seq=2215467234), prints
`cksum=bad`. The laptop's TCP dropped it. Frame 16 (the next 656 bytes)
arrived fine, so frame 17 acknowledges only up to 2215467234, the start of the
missing segment, and carries a SACK block for the 656 bytes it did get.
Wireshark labels frame 17 "TCP Dup ACK 12#1" with SLE=2215468694
SRE=2215469350. About 230 ms later the server retransmitted the segment in
frame 18 with the same seq, which Wireshark labels "TCP Retransmission", and
this time the checksum is `ok`. Frame 19 then acknowledges everything
up to 2215469350, and the connection closes normally in frames 20 to 22.

**What is frame 24, and what made the router send it?** Frame 24 is an ICMP
Time Exceeded message (`proto=1`) from the router 68.85.2.1 to the laptop, which
Wireshark shows as "Time-to-live exceeded (Time to live exceeded in transit)". It
answers frame 23, a traceroute probe: a UDP datagram to 64.233.169.105 port
33434 sent with a TTL of 1 (and an IPv4 header with options, IHL 7). The
router decremented the TTL to 0, so it discarded the datagram and reported
back. The ICMP message quotes the probe's IPv4 header, which is how traceroute
learns the address of the first hop.

## Known Bugs or Issues

None known. Every capture behaves as the assignment describes, and a scratch
fuzz run of every truncation point and 200,000 random byte corruptions of the
course captures under AddressSanitizer and UndefinedBehaviorSanitizer found no
crashes, out-of-bounds reads or leaks.

## Experience

Ok I am going to start out this reflection with a related but outside of the project scope observation. For the semester up to this point I have been using claude inside a powershell instance but not one loaded through windows terminal, one that was loaded inside legacy power shell. Some of claudes responses were hard to read or just had a bunch of ? mark boxes when the character set the old shell uses ran into a code that it did not know how to display as a character or symbol. Right before doing this project I finally stoped being lazy and downloaded the new windows terminal from the microsoft store and my experiance was improved considerably. Not only is the new terminal easier to read and work within but it also has better formatting of claudes outputs plus the multiple tabs allowing for differnt terminal windows to be open and easily swaped between also helped me work on this project efficiently. I can not beleive I waited this long to get an improvment that large, I would 100% recommend eveyone with an older windows install to get the new updated terminal from the store rather than use the legacy tools.

Moving on to more related experiance information though I really enjoyed this project. Being a guy who is super interested in cyber security wire shark has always been a tool I try to mess around with from time to time. It was cool to see the differences in what I see in wire shark and what a detialed, custom parser is able to pull out of a pcap file. For example the byte counts on some of the packets were far more percise when our parser looked over the files compared to when wireshark did. Often times wireshark would round the bytes to an easier to understand / read number which in most cases would be fine but it wouldn't be find in all which is where a parser like this might come in handy. I also really liked how the project was set up to for a mix between machine writen code / test, and human smoke tests. Knowing how to integrate a human into the loop of AI driven development post assigning the agent a task to complete is sometimes hard but I really do like the idea of sanity checking its output just like we did in this assignment and that is something I will certainly make sure to impliment in my AI driven development workflow in the future.
