# Submission Report

- Submission generated at 12/02/2026 at 22:03:51

- Machine info: Linux runnervm3lb7s 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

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

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:1273:test_pcap_little_endian:PASS
tests/lab-test.c:1274:test_pcap_big_endian:PASS
tests/lab-test.c:1275:test_pcap_cut_inside_file_header:PASS
tests/lab-test.c:1276:test_pcap_pcapng:PASS
tests/lab-test.c:1277:test_pcap_bad_magic:PASS
tests/lab-test.c:1278:test_pcap_bad_version:PASS
tests/lab-test.c:1279:test_pcap_bad_linktype:PASS
tests/lab-test.c:1280:test_pcap_no_records:PASS
tests/lab-test.c:1281:test_pcap_cut_inside_record_header:PASS
tests/lab-test.c:1282:test_pcap_cut_inside_record_data:PASS
tests/lab-test.c:1283:test_pcap_huge_caplen_does_not_wrap:PASS
tests/lab-test.c:1284:test_pcap_caplen_greater_than_origlen:PASS
tests/lab-test.c:1285:test_pcap_strerror:PASS
tests/lab-test.c:1287:test_parse_ethernet:PASS
tests/lab-test.c:1288:test_parse_arp:PASS
tests/lab-test.c:1289:test_parse_arp_malformed:PASS
tests/lab-test.c:1290:test_parse_ipv4:PASS
tests/lab-test.c:1291:test_parse_ipv4_with_options:PASS
tests/lab-test.c:1292:test_parse_ipv4_fragment_fields:PASS
tests/lab-test.c:1293:test_parse_ipv4_malformed:PASS
tests/lab-test.c:1294:test_parse_ipv4_total_length_and_snaplen:PASS
tests/lab-test.c:1295:test_parse_tcp:PASS
tests/lab-test.c:1296:test_parse_tcp_malformed:PASS
tests/lab-test.c:1297:test_parse_udp:PASS
tests/lab-test.c:1298:test_parse_udp_malformed:PASS
tests/lab-test.c:1299:test_cksum_rfc1071_example:PASS
tests/lab-test.c:1300:test_cksum_odd_length:PASS
tests/lab-test.c:1301:test_cksum_carries_more_than_once:PASS
tests/lab-test.c:1302:test_ipv4_header_cksum_ok:PASS
tests/lab-test.c:1303:test_transport_cksum:PASS
tests/lab-test.c:1304:test_format_mac:PASS
tests/lab-test.c:1305:test_format_ipv4:PASS
tests/lab-test.c:1306:test_format_tcp_flags:PASS
tests/lab-test.c:1308:test_decode_ethernet:PASS
tests/lab-test.c:1309:test_decode_arp:PASS
tests/lab-test.c:1310:test_decode_ipv4_lines:PASS
tests/lab-test.c:1311:test_decode_tcp:PASS
tests/lab-test.c:1312:test_decode_tcp_padding_is_not_payload:PASS
tests/lab-test.c:1313:test_decode_tcp_no_flags:PASS
tests/lab-test.c:1314:test_decode_tcp_bad_and_partial:PASS
tests/lab-test.c:1315:test_decode_tcp_malformed:PASS
tests/lab-test.c:1316:test_decode_udp:PASS
tests/lab-test.c:1317:test_decode_udp_with_padding:PASS
tests/lab-test.c:1318:test_decode_udp_malformed:PASS
tests/lab-test.c:1319:test_decode_frame_flow_obs:PASS
tests/lab-test.c:1321:test_format_elapsed:PASS
tests/lab-test.c:1322:test_flow_table_both_directions:PASS
tests/lab-test.c:1323:test_flow_table_keeps_flows_apart:PASS
tests/lab-test.c:1324:test_flow_table_grows:PASS
tests/lab-test.c:1325:test_flow_table_print:PASS
tests/lab-test.c:1326:test_run_report:PASS
tests/lab-test.c:1327:test_run_report_summary_only:PASS
tests/lab-test.c:1328:test_run_report_empty_capture:PASS
tests/lab-test.c:1329:test_run_report_truncated_record:PASS
tests/lab-test.c:1330:test_run_report_bad_file_header:PASS
tests/lab-test.c:1332:test_capture_malformed_matches_expected:PASS
tests/lab-test.c:1333:test_capture_byte_orders_match:PASS
tests/lab-test.c:1334:test_capture_summary_only:PASS
tests/lab-test.c:1335:test_capture_snaplen:PASS
tests/lab-test.c:1336:test_capture_truncated:PASS

-----------------------
60 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:1273:test_pcap_little_endian:PASS
tests/lab-test.c:1274:test_pcap_big_endian:PASS
tests/lab-test.c:1275:test_pcap_cut_inside_file_header:PASS
tests/lab-test.c:1276:test_pcap_pcapng:PASS
tests/lab-test.c:1277:test_pcap_bad_magic:PASS
tests/lab-test.c:1278:test_pcap_bad_version:PASS
tests/lab-test.c:1279:test_pcap_bad_linktype:PASS
tests/lab-test.c:1280:test_pcap_no_records:PASS
tests/lab-test.c:1281:test_pcap_cut_inside_record_header:PASS
tests/lab-test.c:1282:test_pcap_cut_inside_record_data:PASS
tests/lab-test.c:1283:test_pcap_huge_caplen_does_not_wrap:PASS
tests/lab-test.c:1284:test_pcap_caplen_greater_than_origlen:PASS
tests/lab-test.c:1285:test_pcap_strerror:PASS
tests/lab-test.c:1287:test_parse_ethernet:PASS
tests/lab-test.c:1288:test_parse_arp:PASS
tests/lab-test.c:1289:test_parse_arp_malformed:PASS
tests/lab-test.c:1290:test_parse_ipv4:PASS
tests/lab-test.c:1291:test_parse_ipv4_with_options:PASS
tests/lab-test.c:1292:test_parse_ipv4_fragment_fields:PASS
tests/lab-test.c:1293:test_parse_ipv4_malformed:PASS
tests/lab-test.c:1294:test_parse_ipv4_total_length_and_snaplen:PASS
tests/lab-test.c:1295:test_parse_tcp:PASS
tests/lab-test.c:1296:test_parse_tcp_malformed:PASS
tests/lab-test.c:1297:test_parse_udp:PASS
tests/lab-test.c:1298:test_parse_udp_malformed:PASS
tests/lab-test.c:1299:test_cksum_rfc1071_example:PASS
tests/lab-test.c:1300:test_cksum_odd_length:PASS
tests/lab-test.c:1301:test_cksum_carries_more_than_once:PASS
tests/lab-test.c:1302:test_ipv4_header_cksum_ok:PASS
tests/lab-test.c:1303:test_transport_cksum:PASS
tests/lab-test.c:1304:test_format_mac:PASS
tests/lab-test.c:1305:test_format_ipv4:PASS
tests/lab-test.c:1306:test_format_tcp_flags:PASS
tests/lab-test.c:1308:test_decode_ethernet:PASS
tests/lab-test.c:1309:test_decode_arp:PASS
tests/lab-test.c:1310:test_decode_ipv4_lines:PASS
tests/lab-test.c:1311:test_decode_tcp:PASS
tests/lab-test.c:1312:test_decode_tcp_padding_is_not_payload:PASS
tests/lab-test.c:1313:test_decode_tcp_no_flags:PASS
tests/lab-test.c:1314:test_decode_tcp_bad_and_partial:PASS
tests/lab-test.c:1315:test_decode_tcp_malformed:PASS
tests/lab-test.c:1316:test_decode_udp:PASS
tests/lab-test.c:1317:test_decode_udp_with_padding:PASS
tests/lab-test.c:1318:test_decode_udp_malformed:PASS
tests/lab-test.c:1319:test_decode_frame_flow_obs:PASS
tests/lab-test.c:1321:test_format_elapsed:PASS
tests/lab-test.c:1322:test_flow_table_both_directions:PASS
tests/lab-test.c:1323:test_flow_table_keeps_flows_apart:PASS
tests/lab-test.c:1324:test_flow_table_grows:PASS
tests/lab-test.c:1325:test_flow_table_print:PASS
tests/lab-test.c:1326:test_run_report:PASS
tests/lab-test.c:1327:test_run_report_summary_only:PASS
tests/lab-test.c:1328:test_run_report_empty_capture:PASS
tests/lab-test.c:1329:test_run_report_truncated_record:PASS
tests/lab-test.c:1330:test_run_report_bad_file_header:PASS
tests/lab-test.c:1332:test_capture_malformed_matches_expected:PASS
tests/lab-test.c:1333:test_capture_byte_orders_match:PASS
tests/lab-test.c:1334:test_capture_summary_only:PASS
tests/lab-test.c:1335:test_capture_snaplen:PASS
tests/lab-test.c:1336:test_capture_truncated:PASS

-----------------------
60 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      363      363   100%
------------------------------------------------------------------------------
TOTAL                                          363      363   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:1273:test_pcap_little_endian:PASS
tests/lab-test.c:1274:test_pcap_big_endian:PASS
tests/lab-test.c:1275:test_pcap_cut_inside_file_header:PASS
tests/lab-test.c:1276:test_pcap_pcapng:PASS
tests/lab-test.c:1277:test_pcap_bad_magic:PASS
tests/lab-test.c:1278:test_pcap_bad_version:PASS
tests/lab-test.c:1279:test_pcap_bad_linktype:PASS
tests/lab-test.c:1280:test_pcap_no_records:PASS
tests/lab-test.c:1281:test_pcap_cut_inside_record_header:PASS
tests/lab-test.c:1282:test_pcap_cut_inside_record_data:PASS
tests/lab-test.c:1283:test_pcap_huge_caplen_does_not_wrap:PASS
tests/lab-test.c:1284:test_pcap_caplen_greater_than_origlen:PASS
tests/lab-test.c:1285:test_pcap_strerror:PASS
tests/lab-test.c:1287:test_parse_ethernet:PASS
tests/lab-test.c:1288:test_parse_arp:PASS
tests/lab-test.c:1289:test_parse_arp_malformed:PASS
tests/lab-test.c:1290:test_parse_ipv4:PASS
tests/lab-test.c:1291:test_parse_ipv4_with_options:PASS
tests/lab-test.c:1292:test_parse_ipv4_fragment_fields:PASS
tests/lab-test.c:1293:test_parse_ipv4_malformed:PASS
tests/lab-test.c:1294:test_parse_ipv4_total_length_and_snaplen:PASS
tests/lab-test.c:1295:test_parse_tcp:PASS
tests/lab-test.c:1296:test_parse_tcp_malformed:PASS
tests/lab-test.c:1297:test_parse_udp:PASS
tests/lab-test.c:1298:test_parse_udp_malformed:PASS
tests/lab-test.c:1299:test_cksum_rfc1071_example:PASS
tests/lab-test.c:1300:test_cksum_odd_length:PASS
tests/lab-test.c:1301:test_cksum_carries_more_than_once:PASS
tests/lab-test.c:1302:test_ipv4_header_cksum_ok:PASS
tests/lab-test.c:1303:test_transport_cksum:PASS
tests/lab-test.c:1304:test_format_mac:PASS
tests/lab-test.c:1305:test_format_ipv4:PASS
tests/lab-test.c:1306:test_format_tcp_flags:PASS
tests/lab-test.c:1308:test_decode_ethernet:PASS
tests/lab-test.c:1309:test_decode_arp:PASS
tests/lab-test.c:1310:test_decode_ipv4_lines:PASS
tests/lab-test.c:1311:test_decode_tcp:PASS
tests/lab-test.c:1312:test_decode_tcp_padding_is_not_payload:PASS
tests/lab-test.c:1313:test_decode_tcp_no_flags:PASS
tests/lab-test.c:1314:test_decode_tcp_bad_and_partial:PASS
tests/lab-test.c:1315:test_decode_tcp_malformed:PASS
tests/lab-test.c:1316:test_decode_udp:PASS
tests/lab-test.c:1317:test_decode_udp_with_padding:PASS
tests/lab-test.c:1318:test_decode_udp_malformed:PASS
tests/lab-test.c:1319:test_decode_frame_flow_obs:PASS
tests/lab-test.c:1321:test_format_elapsed:PASS
tests/lab-test.c:1322:test_flow_table_both_directions:PASS
tests/lab-test.c:1323:test_flow_table_keeps_flows_apart:PASS
tests/lab-test.c:1324:test_flow_table_grows:PASS
tests/lab-test.c:1325:test_flow_table_print:PASS
tests/lab-test.c:1326:test_run_report:PASS
tests/lab-test.c:1327:test_run_report_summary_only:PASS
tests/lab-test.c:1328:test_run_report_empty_capture:PASS
tests/lab-test.c:1329:test_run_report_truncated_record:PASS
tests/lab-test.c:1330:test_run_report_bad_file_header:PASS
tests/lab-test.c:1332:test_capture_malformed_matches_expected:PASS
tests/lab-test.c:1333:test_capture_byte_orders_match:PASS
tests/lab-test.c:1334:test_capture_summary_only:PASS
tests/lab-test.c:1335:test_capture_snaplen:PASS
tests/lab-test.c:1336:test_capture_truncated:PASS

-----------------------
60 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ======================================================================== */
/* Byte readers                                                             */
/* ======================================================================== */

/*
 * Every multi-byte value is built one byte at a time with shifts, so the
 * byte order is a decision made here and never an accident of the machine,
 * and no read is ever unaligned. Callers check that the bytes are there.
 */

static uint16_t rd_u16_be(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[0] << 8) | (unsigned)p[1]);
}

static uint16_t rd_u16_le(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[1] << 8) | (unsigned)p[0]);
}

static uint32_t rd_u32_be(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t rd_u32_le(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

static uint16_t rd_u16(const uint8_t *p, bool big_endian)
{
  return big_endian ? rd_u16_be(p) : rd_u16_le(p);
}

static uint32_t rd_u32(const uint8_t *p, bool big_endian)
{
  return big_endian ? rd_u32_be(p) : rd_u32_le(p);
}

/* ======================================================================== */
/* Layer 1: pcap reader                                                     */
/* ======================================================================== */

pcap_status pcap_open(pcap_reader *r, const uint8_t *data, size_t len)
{
  memset(r, 0, sizeof *r);
  r->data = data;
  r->len = len;

  // pcapng is checked first so a short pcapng file still gets the helpful
  // message, since saving as pcapng is the mistake people actually make
  if (len >= 4 && data[0] == 0x0a && data[1] == 0x0d && data[2] == 0x0d &&
      data[3] == 0x0a)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HDR_LEN)
  {
    return PCAP_ERR_SHORT_HEADER;
  }

  if (rd_u32_le(data) == PCAP_MAGIC)
  {
    r->big_endian = false;
  }
  else if (rd_u32_be(data) == PCAP_MAGIC)
  {
    r->big_endian = true;
  }
  else
  {
    return PCAP_ERR_MAGIC;
  }

  r->version_major = rd_u16(data + 4, r->big_endian);
  r->version_minor = rd_u16(data + 6, r->big_endian);
  r->snaplen = rd_u32(data + 16, r->big_endian);
  r->linktype = rd_u32(data + 20, r->big_endian);

  if (r->version_major != 2)
  {
    return PCAP_ERR_VERSION;
  }
  if (r->linktype != PCAP_LINKTYPE_ETHERNET)
  {
    return PCAP_ERR_LINKTYPE;
  }

  r->offset = PCAP_FILE_HDR_LEN;
  return PCAP_OK;
}

pcap_status pcap_next(pcap_reader *r, pcap_record *rec)
{
  if (r->offset == r->len)
  {
    return PCAP_END;
  }

  // offset never passes len, so this subtraction cannot wrap
  size_t left = r->len - r->offset;
  if (left < PCAP_REC_HDR_LEN)
  {
    return PCAP_ERR_RECORD_HEADER;
  }

  const uint8_t *h = r->data + r->offset;
  rec->ts_sec = rd_u32(h, r->big_endian);
  rec->ts_usec = rd_u32(h + 4, r->big_endian);
  rec->caplen = rd_u32(h + 8, r->big_endian);
  rec->origlen = rd_u32(h + 12, r->big_endian);
  rec->data = NULL;

  if (rec->caplen > rec->origlen)
  {
    return PCAP_ERR_CAPLEN;
  }
  // compare against what is left rather than adding to offset, so a huge
  // caplen cannot overflow the sum
  if (rec->caplen > left - PCAP_REC_HDR_LEN)
  {
    return PCAP_ERR_RECORD_DATA;
  }

  rec->data = h + PCAP_REC_HDR_LEN;
  r->offset += PCAP_REC_HDR_LEN + (size_t)rec->caplen;
  r->records++;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status s)
{
  switch (s)
  {
  case PCAP_OK:
    return "ok";
  case PCAP_END:
    return "end of capture";
  case PCAP_ERR_SHORT_HEADER:
    return "file is shorter than the 24 byte pcap header";
  case PCAP_ERR_PCAPNG:
    return "this is a pcapng file, not pcap; in Wireshark use Save As "
           "\"Wireshark/tcpdump/... - pcap\"";
  case PCAP_ERR_MAGIC:
    return "not a pcap file (bad magic number)";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version (expected 2)";
  case PCAP_ERR_LINKTYPE:
    return "unsupported link type (expected 1, Ethernet)";
  case PCAP_ERR_RECORD_HEADER:
    return "record header runs past the end of the file";
  case PCAP_ERR_RECORD_DATA:
    return "record data runs past the end of the file";
  case PCAP_ERR_CAPLEN:
    return "captured length is greater than the original length";
  }
  return "unknown pcap error";
}

/* ======================================================================== */
/* Layer 2: header parsers                                                  */
/* ======================================================================== */

bool parse_ethernet(const uint8_t *buf, size_t len, eth_header *out)
{
  if (len < ETH_HDR_LEN)
  {
    return false;
  }
  memcpy(out->dst, buf, 6);
  memcpy(out->src, buf + 6, 6);
  out->ethertype = rd_u16_be(buf + 12);
  return true;
}

bool parse_arp(const uint8_t *buf, size_t len, arp_header *out)
{
  if (len < ARP_LEN)
  {
    return false;
  }
  out->htype = rd_u16_be(buf);
  out->ptype = rd_u16_be(buf + 2);
  out->hlen = buf[4];
  out->plen = buf[5];
  out->op = rd_u16_be(buf + 6);
  if (out->htype != 1 || out->ptype != ETHERTYPE_IPV4 || out->hlen != 6 ||
      out->plen != 4)
  {
    return false;
  }
  memcpy(out->sha, buf + 8, 6);
  memcpy(out->spa, buf + 14, 4);
  memcpy(out->tha, buf + 18, 6);
  memcpy(out->tpa, buf + 24, 4);
  return true;
}

bool parse_ipv4(const uint8_t *buf, size_t len, bool snapped, ipv4_header *out)
{
  if (len < IPV4_MIN_HDR_LEN)
  {
    return false;
  }
  out->version = (uint8_t)(buf[0] >> 4);
  out->ihl = (uint8_t)(buf[0] & 0x0f);
  if (out->version != 4 || out->ihl < 5)
  {
    return false;
  }
  out->header_len = (size_t)out->ihl * 4;
  if (out->header_len > len)
  {
    return false;
  }

  out->total_len = rd_u16_be(buf + 2);
  if (out->total_len < out->header_len)
  {
    return false;
  }
  // a total length past the captured bytes is only legal when the capture
  // itself cut the frame short
  if (out->total_len > len && !snapped)
  {
    return false;
  }

  out->id = rd_u16_be(buf + 4);
  out->df = (buf[6] & 0x40) != 0;
  out->mf = (buf[6] & 0x20) != 0;
  out->frag_offset = (uint16_t)(rd_u16_be(buf + 6) & 0x1fff);
  out->ttl = buf[8];
  out->protocol = buf[9];
  out->checksum = rd_u16_be(buf + 10);
  memcpy(out->src, buf + 12, 4);
  memcpy(out->dst, buf + 16, 4);
  return true;
}

bool parse_tcp(const uint8_t *buf, size_t len, tcp_header *out)
{
  if (len < TCP_MIN_HDR_LEN)
  {
    return false;
  }
  out->data_offset = (uint8_t)(buf[12] >> 4);
  if (out->data_offset < 5)
  {
    return false;
  }
  out->header_len = (size_t)out->data_offset * 4;
  if (out->header_len > len)
  {
    return false;
  }
  out->src_port = rd_u16_be(buf);
  out->dst_port = rd_u16_be(buf + 2);
  out->seq = rd_u32_be(buf + 4);
  out->ack = rd_u32_be(buf + 8);
  out->flags = buf[13];
  out->window = rd_u16_be(buf + 14);
  out->checksum = rd_u16_be(buf + 16);
  out->urgent = rd_u16_be(buf + 18);
  return true;
}

bool parse_udp(const uint8_t *buf, size_t len, size_t ip_payload_len,
               udp_header *out)
{
  if (len < UDP_HDR_LEN)
  {
    return false;
  }
  out->src_port = rd_u16_be(buf);
  out->dst_port = rd_u16_be(buf + 2);
  out->length = rd_u16_be(buf + 4);
  out->checksum = rd_u16_be(buf + 6);
  if (out->length < UDP_HDR_LEN || out->length > ip_payload_len)
  {
    return false;
  }
  return true;
}

uint32_t cksum_add(uint32_t sum, const uint8_t *buf, size_t len)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += rd_u16_be(buf + i);
  }
  // an odd trailing byte is the high half of a word padded with zero
  if (i < len)
  {
    sum += (uint32_t)buf[i] << 8;
  }
  return sum;
}

uint16_t cksum_finish(uint32_t sum)
{
  // a single fold can carry again, so keep folding until it stops
  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)(~sum & 0xffffu);
}

bool ipv4_header_cksum_ok(const uint8_t *buf, size_t len)
{
  return cksum_finish(cksum_add(0, buf, len)) == 0;
}

uint16_t transport_cksum(const ipv4_header *ip, const uint8_t *seg,
                         size_t seg_len)
{
  uint8_t pseudo[12];
  memcpy(pseudo, ip->src, 4);
  memcpy(pseudo + 4, ip->dst, 4);
  pseudo[8] = 0;
  pseudo[9] = ip->protocol;
  pseudo[10] = (uint8_t)((seg_len >> 8) & 0xff);
  pseudo[11] = (uint8_t)(seg_len & 0xff);

  uint32_t sum = cksum_add(0, pseudo, sizeof pseudo);
  sum = cksum_add(sum, seg, seg_len);
  return cksum_finish(sum);
}

void format_mac(const uint8_t mac[6], char *out, size_t out_len)
{
  snprintf(out, out_len, "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)mac[0],
           (unsigned)mac[1], (unsigned)mac[2], (unsigned)mac[3],
           (unsigned)mac[4], (unsigned)mac[5]);
}

void format_ipv4(const uint8_t ip[4], char *out, size_t out_len)
{
  snprintf(out, out_len, "%u.%u.%u.%u", (unsigned)ip[0], (unsigned)ip[1],
           (unsigned)ip[2], (unsigned)ip[3]);
}

void format_tcp_flags(uint8_t flags, char *out, size_t out_len)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {
      {TCP_FLAG_FIN, 'F'}, {TCP_FLAG_SYN, 'S'}, {TCP_FLAG_RST, 'R'},
      {TCP_FLAG_PSH, 'P'}, {TCP_FLAG_URG, 'U'}, {TCP_FLAG_ECE, 'E'},
      {TCP_FLAG_CWR, 'W'},
  };

  char tmp[TCP_FLAGS_STR_LEN];
  size_t n = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      tmp[n++] = order[i].letter;
    }
  }
  if (flags & TCP_FLAG_ACK)
  {
    tmp[n++] = '.';
  }
  tmp[n] = '\0';

  snprintf(out, out_len, "%s", n == 0 ? "none" : tmp);
}

/* ======================================================================== */
/* Layer 3: decoding and reporting                                          */
/* ======================================================================== */

static void decode_arp(const uint8_t *buf, size_t len, char *line,
                       size_t line_len)
{
  arp_header arp;
  if (!parse_arp(buf, len, &arp))
  {
    snprintf(line, line_len, "malformed ARP");
    return;
  }

  char spa[IPV4_STR_LEN];
  char tpa[IPV4_STR_LEN];
  char sha[MAC_STR_LEN];
  format_ipv4(arp.spa, spa, sizeof spa);
  format_ipv4(arp.tpa, tpa, sizeof tpa);
  format_mac(arp.sha, sha, sizeof sha);

  if (arp.op == 1)
  {
    snprintf(line, line_len, "ARP request who-has %s tell %s", tpa, spa);
  }
  else if (arp.op == 2)
  {
    snprintf(line, line_len, "ARP reply %s is-at %s", spa, sha);
  }
  else
  {
    snprintf(line, line_len, "ARP op=%u", (unsigned)arp.op);
  }
}

static void fill_obs(flow_obs *obs, const ipv4_header *ip, uint16_t sport,
                     uint16_t dport)
{
  obs->valid = true;
  obs->proto = ip->protocol;
  memcpy(obs->src, ip->src, 4);
  memcpy(obs->dst, ip->dst, 4);
  obs->sport = sport;
  obs->dport = dport;
}

/*
 * seg holds avail captured bytes of a segment whose length according to the
 * IPv4 header is seg_len. avail never counts Ethernet padding.
 */
static void decode_tcp(const ipv4_header *ip, const uint8_t *seg, size_t avail,
                       size_t seg_len, const char *src, const char *dst,
                       char *line, size_t line_len, flow_obs *obs)
{
  tcp_header tcp;
  if (!parse_tcp(seg, avail, &tcp))
  {
    snprintf(line, line_len, "malformed TCP");
    return;
  }

  const char *status;
  if (avail < seg_len)
  {
    status = "partial";
  }
  else
  {
    status = transport_cksum(ip, seg, seg_len) == 0 ? "ok" : "bad";
  }

  char flags[TCP_FLAGS_STR_LEN];
  format_tcp_flags(tcp.flags, flags, sizeof flags);

  // parse_tcp guarantees header_len <= avail <= seg_len
  snprintf(line, line_len,
           "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
           " win=%u len=%zu cksum=%s",
           src, (unsigned)tcp.src_port, dst, (unsigned)tcp.dst_port, flags,
           tcp.seq, tcp.ack, (unsigned)tcp.window, seg_len - tcp.header_len,
           status);
  fill_obs(obs, ip, tcp.src_port, tcp.dst_port);
}

static void decode_udp(const ipv4_header *ip, const uint8_t *seg, size_t avail,
                       size_t seg_len, const char *src, const char *dst,
                       char *line, size_t line_len, flow_obs *obs)
{
  udp_header udp;
  if (!parse_udp(seg, avail, seg_len, &udp))
  {
    snprintf(line, line_len, "malformed UDP");
    return;
  }

  const char *status;
  if (udp.checksum == 0)
  {
    status = "none";
  }
  else if (avail < udp.length)
  {
    status = "partial";
  }
  else
  {
    status = transport_cksum(ip, seg, udp.length) == 0 ? "ok" : "bad";
  }

  snprintf(line, line_len, "UDP %s:%u > %s:%u len=%u cksum=%s", src,
           (unsigned)udp.src_port, dst, (unsigned)udp.dst_port,
           (unsigned)udp.length - UDP_HDR_LEN, status);
  fill_obs(obs, ip, udp.src_port, udp.dst_port);
}

static void decode_ipv4(const uint8_t *buf, size_t len, bool snapped,
                        char *line, size_t line_len, flow_obs *obs)
{
  ipv4_header ip;
  if (!parse_ipv4(buf, len, snapped, &ip))
  {
    snprintf(line, line_len, "malformed IPv4");
    return;
  }

  char src[IPV4_STR_LEN];
  char dst[IPV4_STR_LEN];
  format_ipv4(ip.src, src, sizeof src);
  format_ipv4(ip.dst, dst, sizeof dst);
  unsigned proto = ip.protocol;

  if (!ipv4_header_cksum_ok(buf, ip.header_len))
  {
    snprintf(line, line_len, "IPv4 %s > %s proto=%u bad-header-cksum", src,
             dst, proto);
    return;
  }
  if (ip.mf || ip.frag_offset != 0)
  {
    snprintf(line, line_len, "IPv4 %s > %s proto=%u fragment", src, dst,
             proto);
    return;
  }
  if (proto != IPPROTO_NUM_TCP && proto != IPPROTO_NUM_UDP)
  {
    snprintf(line, line_len, "IPv4 %s > %s proto=%u", src, dst, proto);
    return;
  }

  // the transport header starts IHL * 4 bytes in, and bytes past the total
  // length are Ethernet padding
  const uint8_t *seg = buf + ip.header_len;
  size_t seg_len = (size_t)ip.total_len - ip.header_len;
  size_t avail = len - ip.header_len;
  if (avail > seg_len)
  {
    avail = seg_len;
  }

  if (proto == IPPROTO_NUM_TCP)
  {
    decode_tcp(&ip, seg, avail, seg_len, src, dst, line, line_len, obs);
  }
  else
  {
    decode_udp(&ip, seg, avail, seg_len, src, dst, line, line_len, obs);
  }
}

void decode_frame(const uint8_t *frame, size_t caplen, uint32_t origlen,
                  char *line, size_t line_len, flow_obs *obs)
{
  memset(obs, 0, sizeof *obs);

  eth_header eth;
  if (!parse_ethernet(frame, caplen, &eth))
  {
    snprintf(line, line_len, "malformed Ethernet");
    return;
  }

  const uint8_t *payload = frame + ETH_HDR_LEN;
  size_t payload_len = caplen - ETH_HDR_LEN;

  if (eth.ethertype == ETHERTYPE_ARP)
  {
    decode_arp(payload, payload_len, line, line_len);
  }
  else if (eth.ethertype == ETHERTYPE_IPV4)
  {
    decode_ipv4(payload, payload_len, caplen < origlen, line, line_len, obs);
  }
  else
  {
    snprintf(line, line_len, "Ethernet type=0x%04x", (unsigned)eth.ethertype);
  }
}

void format_elapsed(uint32_t sec0, uint32_t usec0, uint32_t sec, uint32_t usec,
                    char *out, size_t out_len)
{
  // integer microseconds, so there is no floating point rounding
  int64_t us = ((int64_t)sec - (int64_t)sec0) * 1000000 +
               ((int64_t)usec - (int64_t)usec0);
  const char *sign = "";
  if (us < 0)
  {
    sign = "-";
    us = -us;
  }
  snprintf(out, out_len, "%s%" PRId64 ".%06" PRId64, sign, us / 1000000,
           us % 1000000);
}

void flow_table_init(flow_table *t)
{
  t->items = NULL;
  t->count = 0;
  t->cap = 0;
}

static bool same_endpoint(const uint8_t a_ip[4], uint16_t a_port,
                          const uint8_t b_ip[4], uint16_t b_port)
{
  return a_port == b_port && memcmp(a_ip, b_ip, 4) == 0;
}

bool flow_table_add(flow_table *t, const flow_obs *obs, uint32_t origlen)
{
  for (size_t i = 0; i < t->count; i++)
  {
    flow *f = &t->items[i];
    if (f->proto != obs->proto)
    {
      continue;
    }
    bool forward = same_endpoint(f->a_ip, f->a_port, obs->src, obs->sport) &&
                   same_endpoint(f->b_ip, f->b_port, obs->dst, obs->dport);
    bool reverse = same_endpoint(f->a_ip, f->a_port, obs->dst, obs->dport) &&
                   same_endpoint(f->b_ip, f->b_port, obs->src, obs->sport);
    if (forward || reverse)
    {
      f->packets++;
      f->bytes += origlen;
      return true;
    }
  }

  if (t->count == t->cap)
  {
    size_t new_cap = t->cap == 0 ? 8 : t->cap * 2;
    flow *items = realloc(t->items, new_cap * sizeof *items);
    if (items == NULL) // GCOVR_EXCL_START
    {
      return false; // realloc failed, the table is left as it was
    } // GCOVR_EXCL_STOP
    t->items = items;
    t->cap = new_cap;
  }

  flow *f = &t->items[t->count++];
  f->proto = obs->proto;
  memcpy(f->a_ip, obs->src, 4);
  memcpy(f->b_ip, obs->dst, 4);
  f->a_port = obs->sport;
  f->b_port = obs->dport;
  f->packets = 1;
  f->bytes = origlen;
  return true;
}

void flow_table_print(const flow_table *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++)
  {
    const flow *f = &t->items[i];
    char a[IPV4_STR_LEN];
    char b[IPV4_STR_LEN];
    format_ipv4(f->a_ip, a, sizeof a);
    format_ipv4(f->b_ip, b, sizeof b);
    fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
            f->proto == IPPROTO_NUM_TCP ? "TCP" : "UDP", a,
            (unsigned)f->a_port, b, (unsigned)f->b_port, f->packets,
            f->bytes);
  }
}

void flow_table_free(flow_table *t)
{
  free(t->items);
  flow_table_init(t);
}

int run_report(const uint8_t *data, size_t len, bool summary_only, FILE *out,
               FILE *err)
{
  pcap_reader r;
  pcap_status st = pcap_open(&r, data, len);
  if (st != PCAP_OK)
  {
    fprintf(err, "myapp: file header: %s\n", pcap_strerror(st));
    return 2;
  }

  flow_table flows;
  flow_table_init(&flows);

  pcap_record rec;
  uint32_t sec0 = 0;
  uint32_t usec0 = 0;
  while ((st = pcap_next(&r, &rec)) == PCAP_OK)
  {
    if (r.records == 1)
    {
      sec0 = rec.ts_sec;
      usec0 = rec.ts_usec;
    }

    char line[LINE_LEN];
    flow_obs obs;
    decode_frame(rec.data, rec.caplen, rec.origlen, line, sizeof line, &obs);

    if (!summary_only)
    {
      char elapsed[ELAPSED_STR_LEN];
      format_elapsed(sec0, usec0, rec.ts_sec, rec.ts_usec, elapsed,
                     sizeof elapsed);
      fprintf(out, "%" PRIu32 " %s %s\n", r.records, elapsed, line);
    }

    if (obs.valid && !flow_table_add(&flows, &obs, rec.origlen))
    { // GCOVR_EXCL_START
      fprintf(err, "myapp: out of memory\n");
      flow_table_free(&flows);
      return 2;
    } // GCOVR_EXCL_STOP
  }

  if (st != PCAP_END)
  {
    // the bad record is the one after the last record handed out
    fprintf(err, "myapp: frame %" PRIu32 ": %s\n", r.records + 1,
            pcap_strerror(st));
    flow_table_free(&flows);
    return 2;
  }

  if (!summary_only)
  {
    fputc('\n', out);
  }
  flow_table_print(&flows, out);
  flow_table_free(&flows);
  return 0;
}

```

### lab.h

```c

#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * The program is split into three layers:
 *   1. The pcap reader walks a capture that is already in memory.
 *   2. The header parsers decode one protocol header from a bounded buffer.
 *   3. Decoding and reporting turns frames into lines and runs a whole capture.
 * Every function that reads bytes takes a pointer and a length and never
 * looks past that length.
 */

/* ======================================================================== */
/* Layer 1: pcap reader                                                     */
/* ======================================================================== */

#define PCAP_FILE_HDR_LEN 24
#define PCAP_REC_HDR_LEN 16
#define PCAP_MAGIC 0xa1b2c3d4u
#define PCAP_LINKTYPE_ETHERNET 1u

/** Result of opening a capture or reading the next record. */
typedef enum
{
  PCAP_OK = 0,            /* a record was returned */
  PCAP_END,               /* the capture ended cleanly on a record boundary */
  PCAP_ERR_SHORT_HEADER,  /* fewer than 24 bytes for the file header */
  PCAP_ERR_PCAPNG,        /* the file is pcapng, not pcap */
  PCAP_ERR_MAGIC,         /* the magic number is wrong in both byte orders */
  PCAP_ERR_VERSION,       /* the major version is not 2 */
  PCAP_ERR_LINKTYPE,      /* the link type is not 1 (Ethernet) */
  PCAP_ERR_RECORD_HEADER, /* a record header runs past the end of the file */
  PCAP_ERR_RECORD_DATA,   /* a record's data runs past the end of the file */
  PCAP_ERR_CAPLEN         /* captured length is greater than original length */
} pcap_status;

/** State for walking a capture held in memory. */
typedef struct
{
  const uint8_t *data; /* the whole capture, not owned */
  size_t len;          /* number of bytes in data */
  size_t offset;       /* offset of the next record header */
  bool big_endian;     /* byte order of the pcap headers */
  uint16_t version_major;
  uint16_t version_minor;
  uint32_t snaplen;
  uint32_t linktype;
  uint32_t records; /* records handed out so far */
} pcap_reader;

/** One captured frame. data points into the reader's buffer. */
typedef struct
{
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t caplen;  /* bytes present in data */
  uint32_t origlen; /* bytes the frame had on the wire */
  const uint8_t *data;
} pcap_record;

/**
 * @brief Checks the file header and prepares to read records.
 *
 * @param r The reader to initialize.
 * @param data The capture bytes. They must stay valid while r is in use.
 * @param len The number of bytes in data.
 * @return PCAP_OK, or the reason the file header is not valid.
 */
pcap_status pcap_open(pcap_reader *r, const uint8_t *data, size_t len);

/**
 * @brief Reads the next record.
 *
 * @param r A reader that pcap_open accepted.
 * @param rec Filled in when PCAP_OK is returned.
 * @return PCAP_OK, PCAP_END at a clean end of file, or the reason the record
 *         is not valid.
 */
pcap_status pcap_next(pcap_reader *r, pcap_record *rec);

/**
 * @brief Describes a pcap_status in words.
 *
 * @param s The status.
 * @return A static string, never NULL.
 */
const char *pcap_strerror(pcap_status s);

/* ======================================================================== */
/* Layer 2: header parsers                                                  */
/* ======================================================================== */

#define ETH_HDR_LEN 14
#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define ARP_LEN 28
#define IPV4_MIN_HDR_LEN 20
#define TCP_MIN_HDR_LEN 20
#define UDP_HDR_LEN 8
#define IPPROTO_NUM_TCP 6u
#define IPPROTO_NUM_UDP 17u

#define TCP_FLAG_FIN 0x01u
#define TCP_FLAG_SYN 0x02u
#define TCP_FLAG_RST 0x04u
#define TCP_FLAG_PSH 0x08u
#define TCP_FLAG_ACK 0x10u
#define TCP_FLAG_URG 0x20u
#define TCP_FLAG_ECE 0x40u
#define TCP_FLAG_CWR 0x80u

#define MAC_STR_LEN 18       /* "xx:xx:xx:xx:xx:xx" plus the terminator */
#define IPV4_STR_LEN 16      /* "255.255.255.255" plus the terminator */
#define TCP_FLAGS_STR_LEN 16 /* "FSRPUEW." plus the terminator, with room */

typedef struct
{
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t ethertype;
} eth_header;

typedef struct
{
  uint16_t htype;
  uint16_t ptype;
  uint8_t hlen;
  uint8_t plen;
  uint16_t op;
  uint8_t sha[6]; /* sender hardware address */
  uint8_t spa[4]; /* sender protocol address */
  uint8_t tha[6]; /* target hardware address */
  uint8_t tpa[4]; /* target protocol address */
} arp_header;

typedef struct
{
  uint8_t version;
  uint8_t ihl;        /* header length in 32-bit words */
  size_t header_len;  /* ihl * 4 */
  uint16_t total_len; /* header plus payload, from the header */
  uint16_t id;
  bool df;
  bool mf;
  uint16_t frag_offset; /* in 8-byte units */
  uint8_t ttl;
  uint8_t protocol;
  uint16_t checksum;
  uint8_t src[4];
  uint8_t dst[4];
} ipv4_header;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint32_t seq;
  uint32_t ack;
  uint8_t data_offset; /* header length in 32-bit words */
  size_t header_len;   /* data_offset * 4 */
  uint8_t flags;
  uint16_t window;
  uint16_t checksum;
  uint16_t urgent;
} tcp_header;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t length; /* header plus payload, from the header */
  uint16_t checksum;
} udp_header;

/**
 * @brief Decodes an Ethernet II header.
 *
 * @return false when fewer than 14 bytes are available.
 */
bool parse_ethernet(const uint8_t *buf, size_t len, eth_header *out);

/**
 * @brief Decodes an ARP packet for IPv4 over Ethernet.
 *
 * @return false when fewer than 28 bytes are available, or the packet is not
 *         hardware type 1, protocol type 0x0800, address lengths 6 and 4.
 */
bool parse_arp(const uint8_t *buf, size_t len, arp_header *out);

/**
 * @brief Decodes an IPv4 header.
 *
 * @param buf The bytes after the Ethernet header.
 * @param len The number of captured bytes in buf.
 * @param snapped true when the capture cut the frame short (caplen < origlen),
 *        which allows the total length to run past len.
 * @param out Filled in on success.
 * @return false when the header is malformed.
 */
bool parse_ipv4(const uint8_t *buf, size_t len, bool snapped, ipv4_header *out);

/**
 * @brief Decodes a TCP header.
 *
 * @param buf The start of the segment.
 * @param len The captured segment bytes, not counting Ethernet padding.
 * @return false when the header is malformed or runs past len.
 */
bool parse_tcp(const uint8_t *buf, size_t len, tcp_header *out);

/**
 * @brief Decodes a UDP header.
 *
 * @param buf The start of the datagram.
 * @param len The captured datagram bytes, not counting Ethernet padding.
 * @param ip_payload_len The IPv4 total length minus the IPv4 header length.
 * @return false when the header is malformed.
 */
bool parse_udp(const uint8_t *buf, size_t len, size_t ip_payload_len,
               udp_header *out);

/**
 * @brief Adds bytes to a running Internet checksum (RFC 1071).
 *
 * Only the last chunk added may have an odd length. Its final byte is
 * padded with a zero.
 */
uint32_t cksum_add(uint32_t sum, const uint8_t *buf, size_t len);

/**
 * @brief Folds the carries into 16 bits and returns the one's complement.
 *
 * Data that includes a correct checksum field gives 0.
 */
uint16_t cksum_finish(uint32_t sum);

/**
 * @brief Verifies an IPv4 header checksum.
 *
 * @param buf The IPv4 header.
 * @param len The header length (IHL * 4).
 */
bool ipv4_header_cksum_ok(const uint8_t *buf, size_t len);

/**
 * @brief Computes a TCP or UDP checksum over the pseudo header and segment.
 *
 * @param ip The IPv4 header that carried the segment.
 * @param seg The whole segment, including its checksum field.
 * @param seg_len The length of the segment.
 * @return 0 when the checksum in the segment is correct.
 */
uint16_t transport_cksum(const ipv4_header *ip, const uint8_t *seg,
                         size_t seg_len);

/** @brief Writes a MAC address as six lowercase hex pairs with colons. */
void format_mac(const uint8_t mac[6], char *out, size_t out_len);

/** @brief Writes an IPv4 address as a dotted quad. */
void format_ipv4(const uint8_t ip[4], char *out, size_t out_len);

/**
 * @brief Writes TCP flags as letters from FSRPUEW, then '.' for ACK.
 *
 * Writes "none" when no flags are set.
 */
void format_tcp_flags(uint8_t flags, char *out, size_t out_len);

/* ======================================================================== */
/* Layer 3: decoding and reporting                                          */
/* ======================================================================== */

#define LINE_LEN 160
#define ELAPSED_STR_LEN 32

/** The endpoints of a TCP or UDP frame, for the flow table. */
typedef struct
{
  bool valid; /* true only for frames that got a TCP or UDP line */
  uint8_t proto;
  uint8_t src[4];
  uint8_t dst[4];
  uint16_t sport;
  uint16_t dport;
} flow_obs;

/** One conversation. Side A is the source of the first packet seen. */
typedef struct
{
  uint8_t proto;
  uint8_t a_ip[4];
  uint8_t b_ip[4];
  uint16_t a_port;
  uint16_t b_port;
  uint64_t packets;
  uint64_t bytes; /* sum of original lengths */
} flow;

typedef struct
{
  flow *items;
  size_t count;
  size_t cap;
} flow_table;

/**
 * @brief Decodes one frame down the stack and describes it.
 *
 * @param frame The captured bytes.
 * @param caplen The number of bytes in frame.
 * @param origlen The frame's length on the wire.
 * @param line Receives the description, without frame number or time.
 * @param line_len The size of line.
 * @param obs Receives the flow endpoints when the frame is TCP or UDP.
 */
void decode_frame(const uint8_t *frame, size_t caplen, uint32_t origlen,
                  char *line, size_t line_len, flow_obs *obs);

/**
 * @brief Writes the time between two timestamps with six decimal places.
 *
 * The result is negative when (sec, usec) comes before (sec0, usec0).
 */
void format_elapsed(uint32_t sec0, uint32_t usec0, uint32_t sec, uint32_t usec,
                    char *out, size_t out_len);

/** @brief Initializes an empty flow table. */
void flow_table_init(flow_table *t);

/**
 * @brief Counts a packet in its flow, adding the flow if it is new.
 *
 * @return false if memory could not be allocated.
 */
bool flow_table_add(flow_table *t, const flow_obs *obs, uint32_t origlen);

/** @brief Prints one line per flow in the order the flows were first seen. */
void flow_table_print(const flow_table *t, FILE *out);

/** @brief Frees the table's memory and leaves it empty. */
void flow_table_free(flow_table *t);

/**
 * @brief Decodes a whole capture and writes the report.
 *
 * @param data The capture bytes.
 * @param len The number of bytes in data.
 * @param summary_only Print only the flow lines.
 * @param out Where the report goes.
 * @param err Where a message goes when the file is not well formed.
 * @return 0 when the whole capture was read, 2 when it is not well formed.
 */
int run_report(const uint8_t *data, size_t len, bool summary_only, FILE *out,
               FILE *err);

#endif // LAB_H

```

### main.c

```c

#define _POSIX_C_SOURCE 200809L

#include "lab.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

#define READ_CHUNK 65536

static void usage(FILE *f)
{
  fprintf(f, "Usage: myapp [-s] <capture>\n"
             "\n"
             "  -s         print only the flow summary\n"
             "  <capture>  a pcap file of Ethernet frames\n");
}

/*
 * Reads a whole file into a malloc'd buffer. Reading in chunks instead of
 * using fseek/ftell works for any stream. Returns 0, or an errno value.
 */
static int read_file(const char *path, uint8_t **out, size_t *out_len)
{
  *out = NULL;
  *out_len = 0;

  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return errno;
  }

  uint8_t *buf = NULL;
  size_t len = 0;
  size_t cap = 0;
  int rc = 0;
  for (;;)
  {
    if (len == cap)
    {
      uint8_t *bigger = realloc(buf, cap + READ_CHUNK);
      if (bigger == NULL)
      {
        rc = ENOMEM;
        break;
      }
      buf = bigger;
      cap += READ_CHUNK;
    }
    size_t n = fread(buf + len, 1, cap - len, f);
    len += n;
    if (n == 0)
    {
      if (ferror(f))
      {
        rc = EIO;
      }
      break;
    }
  }
  fclose(f);

  if (rc != 0)
  {
    free(buf);
    return rc;
  }
  *out = buf;
  *out_len = len;
  return 0;
}

int main(int argc, char *argv[])
{
  // make leak runs the program with no arguments, so this must be a clean,
  // successful path
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    switch (opt)
    {
    case 's':
      summary_only = true;
      break;
    default:
      usage(stderr);
      return 1;
    }
  }
  if (optind != argc - 1)
  {
    usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  uint8_t *data = NULL;
  size_t len = 0;
  int rc = read_file(path, &data, &len);
  if (rc != 0)
  {
    fprintf(stderr, "myapp: %s: %s\n", path, strerror(rc));
    return 2;
  }

  int status = run_report(data, len, summary_only, stdout, stderr);
  free(data);
  return status;
}

```

## Tests Files
### lab-test.c

```c

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

/* ======================================================================== */
/* Fixtures                                                                 */
/* ======================================================================== */

/* Frames copied byte for byte from the course captures. */

/* day-in-the-life.pcap frame 6 */
static const uint8_t ARP_REQUEST[42] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x00, 0x16,
    0x3e, 0x1a, 0x2b, 0x3c, 0x44, 0x55, 0x02, 0x65, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x44, 0x55, 0x02, 0x01};

/* day-in-the-life.pcap frame 7, padded to 60 bytes */
static const uint8_t ARP_REPLY[60] = {
    0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f,
    0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, 0x00, 0x22,
    0x5f, 0x4d, 0x5e, 0x6f, 0x44, 0x55, 0x02, 0x01, 0x00, 0x16, 0x3e, 0x1a,
    0x2b, 0x3c, 0x44, 0x55, 0x02, 0x65};

/* malformed.pcap frame 22: 10.0.0.1:5000 > 10.0.0.2:80 SYN */
static const uint8_t TCP_SYN[54] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06,
    0x66, 0xc7, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
    0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02,
    0x04, 0x00, 0x84, 0x07, 0x00, 0x00};

/* day-in-the-life.pcap frame 10: SYN with 12 bytes of TCP options */
static const uint8_t TCP_SYN_OPTIONS[66] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x34, 0x8a, 0x3e, 0x40, 0x00, 0x40, 0x06,
    0x7f, 0x79, 0x44, 0x55, 0x02, 0x65, 0x40, 0xe9, 0xa9, 0x69, 0xc0, 0x00,
    0x00, 0x50, 0xba, 0x6f, 0x38, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x80, 0x02,
    0xfa, 0xf0, 0x90, 0x47, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x01, 0x03,
    0x03, 0x07, 0x01, 0x01, 0x04, 0x02};

/* day-in-the-life.pcap frame 14: an ACK padded to 60 bytes */
static const uint8_t TCP_PADDED[60] = {
    0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x1f, 0x02, 0x40, 0x00, 0x76, 0x06,
    0xb4, 0xc1, 0x40, 0xe9, 0xa9, 0x69, 0x44, 0x55, 0x02, 0x65, 0x00, 0x50,
    0xc0, 0x00, 0x84, 0x0d, 0x58, 0xe2, 0xba, 0x6f, 0x38, 0x5a, 0x50, 0x10,
    0x04, 0x1a, 0xea, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

/* malformed.pcap frame 16 with a legal UDP length: "hello" */
static const uint8_t UDP_HELLO[47] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
    0x66, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
    0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f};

/* day-in-the-life.pcap frame 23: IHL 7 (IPv4 options), traceroute probe */
static const uint8_t UDP_IP_OPTIONS[82] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x47, 0x00, 0x00, 0x44, 0x41, 0xaa, 0x00, 0x00, 0x01, 0x11,
    0x39, 0xec, 0x44, 0x55, 0x02, 0x65, 0x40, 0xe9, 0xa9, 0x69, 0x07, 0x07,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x79, 0x82, 0x9a, 0x00, 0x28,
    0xb5, 0x78, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55,
    0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f};

#define IP_OFF ETH_HDR_LEN

/* Recomputes the IPv4 header checksum after a test edits the header. */
static void fix_ipv4_cksum(uint8_t *frame)
{
  uint8_t *ip = frame + IP_OFF;
  size_t hl = (size_t)(ip[0] & 0x0f) * 4;
  ip[10] = 0;
  ip[11] = 0;
  uint16_t c = cksum_finish(cksum_add(0, ip, hl));
  ip[10] = (uint8_t)(c >> 8);
  ip[11] = (uint8_t)(c & 0xff);
}

/* Recomputes the TCP or UDP checksum after a test edits the segment. */
static void fix_l4_cksum(uint8_t *frame, size_t frame_len)
{
  ipv4_header ip;
  TEST_ASSERT_TRUE(parse_ipv4(frame + IP_OFF, frame_len - IP_OFF, false, &ip));
  uint8_t *seg = frame + IP_OFF + ip.header_len;
  size_t len = ip.total_len - ip.header_len;
  size_t off = ip.protocol == IPPROTO_NUM_TCP ? 16 : 6;
  seg[off] = 0;
  seg[off + 1] = 0;
  uint16_t c = transport_cksum(&ip, seg, len);
  seg[off] = (uint8_t)(c >> 8);
  seg[off + 1] = (uint8_t)(c & 0xff);
}

static void expect_line(const uint8_t *frame, size_t caplen, uint32_t origlen,
                        const char *expected)
{
  char line[LINE_LEN];
  flow_obs obs;
  decode_frame(frame, caplen, origlen, line, sizeof line, &obs);
  TEST_ASSERT_EQUAL_STRING(expected, line);
}

/* Builds a pcap file in memory in either byte order. */
typedef struct
{
  uint8_t buf[8192];
  size_t len;
  bool be;
} pcap_buf;

static void put_u16(pcap_buf *b, uint16_t v)
{
  if (b->be)
  {
    b->buf[b->len++] = (uint8_t)(v >> 8);
    b->buf[b->len++] = (uint8_t)(v & 0xff);
  }
  else
  {
    b->buf[b->len++] = (uint8_t)(v & 0xff);
    b->buf[b->len++] = (uint8_t)(v >> 8);
  }
}

static void put_u32(pcap_buf *b, uint32_t v)
{
  if (b->be)
  {
    put_u16(b, (uint16_t)(v >> 16));
    put_u16(b, (uint16_t)(v & 0xffff));
  }
  else
  {
    put_u16(b, (uint16_t)(v & 0xffff));
    put_u16(b, (uint16_t)(v >> 16));
  }
}

static void pb_header(pcap_buf *b, bool be, uint16_t major, uint32_t linktype)
{
  b->len = 0;
  b->be = be;
  put_u32(b, PCAP_MAGIC);
  put_u16(b, major);
  put_u16(b, 4);
  put_u32(b, 0);
  put_u32(b, 0);
  put_u32(b, 65535);
  put_u32(b, linktype);
}

static void pb_init(pcap_buf *b, bool be)
{
  pb_header(b, be, 2, PCAP_LINKTYPE_ETHERNET);
}

static void pb_record_header(pcap_buf *b, uint32_t sec, uint32_t usec,
                             uint32_t caplen, uint32_t origlen)
{
  put_u32(b, sec);
  put_u32(b, usec);
  put_u32(b, caplen);
  put_u32(b, origlen);
}

static void pb_add(pcap_buf *b, uint32_t sec, uint32_t usec,
                   const uint8_t *frame, uint32_t caplen, uint32_t origlen)
{
  pb_record_header(b, sec, usec, caplen, origlen);
  memcpy(b->buf + b->len, frame, caplen);
  b->len += caplen;
}

/* Reads everything written to a tmpfile() back as a string. */
static char *slurp(FILE *f)
{
  fflush(f);
  long size = ftell(f);
  TEST_ASSERT_TRUE(size >= 0);
  rewind(f);
  char *s = malloc((size_t)size + 1);
  TEST_ASSERT_NOT_NULL(s);
  size_t n = fread(s, 1, (size_t)size, f);
  s[n] = '\0';
  return s;
}

/* Loads a capture from the repository root, where make check runs. */
static uint8_t *load_file(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  TEST_ASSERT_NOT_NULL_MESSAGE(f, path);
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  rewind(f);
  uint8_t *data = malloc((size_t)size + 1);
  TEST_ASSERT_NOT_NULL(data);
  *len = fread(data, 1, (size_t)size, f);
  fclose(f);
  return data;
}

/* Runs a capture file through run_report and returns stdout as a string. */
static char *report_file(const char *path, bool summary_only, int *status,
                         char **err_text)
{
  size_t len;
  uint8_t *data = load_file(path, &len);
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  *status = run_report(data, len, summary_only, out, err);
  char *text = slurp(out);
  *err_text = slurp(err);
  fclose(out);
  fclose(err);
  free(data);
  return text;
}

void setUp(void)
{
}

void tearDown(void)
{
}

/* ======================================================================== */
/* Layer 1: pcap reader                                                     */
/* ======================================================================== */

static void check_one_record_file(bool be)
{
  pcap_buf b;
  pb_init(&b, be);
  pb_add(&b, 100, 250, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);

  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL(be, r.big_endian);
  TEST_ASSERT_EQUAL_UINT16(2, r.version_major);
  TEST_ASSERT_EQUAL_UINT16(4, r.version_minor);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
  TEST_ASSERT_EQUAL_UINT32(1, r.linktype);

  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(100, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(250, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(54, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(54, rec.origlen);
  TEST_ASSERT_EQUAL_MEMORY(TCP_SYN, rec.data, sizeof TCP_SYN);
  TEST_ASSERT_EQUAL_UINT32(1, r.records);
  TEST_ASSERT_EQUAL_INT(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_little_endian(void)
{
  check_one_record_file(false);
}

void test_pcap_big_endian(void)
{
  check_one_record_file(true);
}

void test_pcap_cut_inside_file_header(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 7));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 23));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 3));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, NULL, 0));
}

void test_pcap_pcapng(void)
{
  uint8_t ng[28] = {0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00, 0x00, 0x00};
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_PCAPNG, pcap_open(&r, ng, sizeof ng));
  // a pcapng file cut short still gets the pcapng message
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_PCAPNG, pcap_open(&r, ng, 4));
  // only the full four byte pattern means pcapng
  ng[3] = 0x0b;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, ng, sizeof ng));
  ng[2] = 0x0b;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, ng, sizeof ng));
  ng[1] = 0x0b;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, ng, sizeof ng));
}

void test_pcap_bad_magic(void)
{
  pcap_buf b;
  pb_init(&b, false);
  b.buf[0] = 0xd5;
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, b.buf, b.len));
}

void test_pcap_bad_version(void)
{
  pcap_buf b;
  pb_header(&b, true, 3, PCAP_LINKTYPE_ETHERNET);
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_VERSION, pcap_open(&r, b.buf, b.len));
}

void test_pcap_bad_linktype(void)
{
  pcap_buf b;
  pb_header(&b, false, 2, 101);
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_LINKTYPE, pcap_open(&r, b.buf, b.len));
}

void test_pcap_no_records(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_cut_inside_record_header(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pb_add(&b, 1, 0, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);
  size_t one_record = b.len;
  pb_record_header(&b, 2, 0, 54, 54);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, one_record + 10));
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_HEADER, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(1, r.records);
}

void test_pcap_cut_inside_record_data(void)
{
  pcap_buf b;
  pb_init(&b, true);
  pb_add(&b, 1, 0, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len - 1));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(0, r.records);
}

void test_pcap_huge_caplen_does_not_wrap(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pb_record_header(&b, 1, 0, 0xffffffffu, 0xffffffffu);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
}

void test_pcap_caplen_greater_than_origlen(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pb_add(&b, 1, 0, TCP_SYN, sizeof TCP_SYN, 40);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_CAPLEN, pcap_next(&r, &rec));
}

void test_pcap_strerror(void)
{
  TEST_ASSERT_EQUAL_STRING("ok", pcap_strerror(PCAP_OK));
  TEST_ASSERT_EQUAL_STRING("end of capture", pcap_strerror(PCAP_END));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_SHORT_HEADER), "24"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_MAGIC), "magic"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_VERSION), "version"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_LINKTYPE), "link"));
  TEST_ASSERT_NOT_NULL(
      strstr(pcap_strerror(PCAP_ERR_RECORD_HEADER), "record header"));
  TEST_ASSERT_NOT_NULL(
      strstr(pcap_strerror(PCAP_ERR_RECORD_DATA), "record data"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_CAPLEN), "captured"));
  TEST_ASSERT_EQUAL_STRING("unknown pcap error",
                           pcap_strerror((pcap_status)99));
}

/* ======================================================================== */
/* Layer 2: header parsers                                                  */
/* ======================================================================== */

void test_parse_ethernet(void)
{
  eth_header eth;
  TEST_ASSERT_TRUE(parse_ethernet(TCP_SYN, 14, &eth));
  TEST_ASSERT_EQUAL_HEX16(0x0800, eth.ethertype);
  const uint8_t dst[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  const uint8_t src[6] = {0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c};
  TEST_ASSERT_EQUAL_MEMORY(dst, eth.dst, 6);
  TEST_ASSERT_EQUAL_MEMORY(src, eth.src, 6);
  TEST_ASSERT_FALSE(parse_ethernet(TCP_SYN, 13, &eth));
  TEST_ASSERT_FALSE(parse_ethernet(NULL, 0, &eth));
}

void test_parse_arp(void)
{
  arp_header arp;
  TEST_ASSERT_TRUE(parse_arp(ARP_REQUEST + 14, 28, &arp));
  TEST_ASSERT_EQUAL_UINT16(1, arp.op);
  const uint8_t spa[4] = {68, 85, 2, 101};
  const uint8_t tpa[4] = {68, 85, 2, 1};
  TEST_ASSERT_EQUAL_MEMORY(spa, arp.spa, 4);
  TEST_ASSERT_EQUAL_MEMORY(tpa, arp.tpa, 4);
  TEST_ASSERT_EQUAL_MEMORY(ARP_REQUEST + 22, arp.sha, 6);
  TEST_ASSERT_EQUAL_MEMORY(ARP_REQUEST + 32, arp.tha, 6);
}

void test_parse_arp_malformed(void)
{
  arp_header arp;
  uint8_t b[28];

  TEST_ASSERT_FALSE(parse_arp(ARP_REQUEST + 14, 27, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[1] = 6; // hardware type 6 (IEEE 802)
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[2] = 0x86; // protocol type 0x86dd
  b[3] = 0xdd;
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[4] = 8; // hardware address length 8
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[5] = 16; // protocol address length 16
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));
}

void test_parse_ipv4(void)
{
  ipv4_header ip;
  TEST_ASSERT_TRUE(parse_ipv4(TCP_SYN_OPTIONS + IP_OFF, 52, false, &ip));
  TEST_ASSERT_EQUAL_UINT8(4, ip.version);
  TEST_ASSERT_EQUAL_UINT8(5, ip.ihl);
  TEST_ASSERT_EQUAL_size_t(20, ip.header_len);
  TEST_ASSERT_EQUAL_UINT16(52, ip.total_len);
  TEST_ASSERT_EQUAL_HEX16(0x8a3e, ip.id);
  TEST_ASSERT_TRUE(ip.df);
  TEST_ASSERT_FALSE(ip.mf);
  TEST_ASSERT_EQUAL_UINT16(0, ip.frag_offset);
  TEST_ASSERT_EQUAL_UINT8(64, ip.ttl);
  TEST_ASSERT_EQUAL_UINT8(6, ip.protocol);
  TEST_ASSERT_EQUAL_HEX16(0x7f79, ip.checksum);
  const uint8_t src[4] = {68, 85, 2, 101};
  const uint8_t dst[4] = {64, 233, 169, 105};
  TEST_ASSERT_EQUAL_MEMORY(src, ip.src, 4);
  TEST_ASSERT_EQUAL_MEMORY(dst, ip.dst, 4);
}

void test_parse_ipv4_with_options(void)
{
  ipv4_header ip;
  TEST_ASSERT_TRUE(parse_ipv4(UDP_IP_OPTIONS + IP_OFF, 68, false, &ip));
  TEST_ASSERT_EQUAL_UINT8(7, ip.ihl);
  TEST_ASSERT_EQUAL_size_t(28, ip.header_len);
  TEST_ASSERT_EQUAL_UINT8(1, ip.ttl);
  TEST_ASSERT_TRUE(ipv4_header_cksum_ok(UDP_IP_OPTIONS + IP_OFF, 28));
}

void test_parse_ipv4_fragment_fields(void)
{
  uint8_t f[sizeof UDP_HELLO];
  ipv4_header ip;

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 6] = 0x20; // more fragments
  TEST_ASSERT_TRUE(parse_ipv4(f + IP_OFF, 33, false, &ip));
  TEST_ASSERT_TRUE(ip.mf);
  TEST_ASSERT_FALSE(ip.df);
  TEST_ASSERT_EQUAL_UINT16(0, ip.frag_offset);

  f[IP_OFF + 6] = 0x1f; // offset bits only, all set
  f[IP_OFF + 7] = 0xff;
  TEST_ASSERT_TRUE(parse_ipv4(f + IP_OFF, 33, false, &ip));
  TEST_ASSERT_FALSE(ip.mf);
  TEST_ASSERT_EQUAL_UINT16(0x1fff, ip.frag_offset);
}

void test_parse_ipv4_malformed(void)
{
  ipv4_header ip;
  uint8_t b[33];

  // fewer than 20 bytes
  TEST_ASSERT_FALSE(parse_ipv4(UDP_HELLO + IP_OFF, 19, false, &ip));

  // version 6
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[0] = 0x65;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));

  // IHL under 5
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[0] = 0x44;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));

  // IHL 15 (60 bytes) runs past the captured bytes
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[0] = 0x4f;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));

  // total length shorter than the header
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[2] = 0x00;
  b[3] = 0x10;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));
}

void test_parse_ipv4_total_length_and_snaplen(void)
{
  ipv4_header ip;
  // total length 33 with only 25 bytes captured: malformed on a full frame,
  // legal when the snaplen cut the frame short
  TEST_ASSERT_FALSE(parse_ipv4(UDP_HELLO + IP_OFF, 25, false, &ip));
  TEST_ASSERT_TRUE(parse_ipv4(UDP_HELLO + IP_OFF, 25, true, &ip));
  TEST_ASSERT_EQUAL_UINT16(33, ip.total_len);
}

void test_parse_tcp(void)
{
  tcp_header tcp;
  TEST_ASSERT_TRUE(parse_tcp(TCP_SYN_OPTIONS + 34, 32, &tcp));
  TEST_ASSERT_EQUAL_UINT16(49152, tcp.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, tcp.dst_port);
  TEST_ASSERT_EQUAL_UINT32(3127851020u, tcp.seq);
  TEST_ASSERT_EQUAL_UINT32(0, tcp.ack);
  TEST_ASSERT_EQUAL_UINT8(8, tcp.data_offset);
  TEST_ASSERT_EQUAL_size_t(32, tcp.header_len);
  TEST_ASSERT_EQUAL_HEX8(TCP_FLAG_SYN, tcp.flags);
  TEST_ASSERT_EQUAL_UINT16(64240, tcp.window);
  TEST_ASSERT_EQUAL_HEX16(0x9047, tcp.checksum);
  TEST_ASSERT_EQUAL_UINT16(0, tcp.urgent);
}

void test_parse_tcp_malformed(void)
{
  tcp_header tcp;
  uint8_t b[20];

  // fewer than 20 bytes
  TEST_ASSERT_FALSE(parse_tcp(TCP_SYN + 34, 19, &tcp));

  // data offset under 5
  memcpy(b, TCP_SYN + 34, sizeof b);
  b[12] = 0x40;
  TEST_ASSERT_FALSE(parse_tcp(b, sizeof b, &tcp));

  // data offset 15 (60 bytes) runs past the 20 bytes there
  b[12] = 0xf0;
  TEST_ASSERT_FALSE(parse_tcp(b, sizeof b, &tcp));

  // options cut off: 32 byte header with only 31 bytes
  TEST_ASSERT_FALSE(parse_tcp(TCP_SYN_OPTIONS + 34, 31, &tcp));
}

void test_parse_udp(void)
{
  udp_header udp;
  TEST_ASSERT_TRUE(parse_udp(UDP_HELLO + 34, 13, 13, &udp));
  TEST_ASSERT_EQUAL_UINT16(5000, udp.src_port);
  TEST_ASSERT_EQUAL_UINT16(6000, udp.dst_port);
  TEST_ASSERT_EQUAL_UINT16(13, udp.length);
  TEST_ASSERT_EQUAL_HEX16(0x7d07, udp.checksum);
  // a UDP length shorter than the IPv4 payload is legal
  TEST_ASSERT_TRUE(parse_udp(UDP_HELLO + 34, 13, 20, &udp));
}

void test_parse_udp_malformed(void)
{
  udp_header udp;
  uint8_t b[13];

  // fewer than 8 bytes
  TEST_ASSERT_FALSE(parse_udp(UDP_HELLO + 34, 7, 13, &udp));

  // UDP length under 8
  memcpy(b, UDP_HELLO + 34, sizeof b);
  b[5] = 4;
  TEST_ASSERT_FALSE(parse_udp(b, sizeof b, 13, &udp));

  // UDP length longer than the IPv4 payload
  b[5] = 200;
  TEST_ASSERT_FALSE(parse_udp(b, sizeof b, 13, &udp));
  TEST_ASSERT_FALSE(parse_udp(UDP_HELLO + 34, 13, 12, &udp));
}

void test_cksum_rfc1071_example(void)
{
  // the worked example in RFC 1071 section 3
  const uint8_t b[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  uint32_t sum = cksum_add(0, b, sizeof b);
  TEST_ASSERT_EQUAL_HEX32(0x2ddf0, sum);
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0xddf2u, cksum_finish(sum));
}

void test_cksum_odd_length(void)
{
  // the odd byte is the high half of a word: 0x0102 + 0x0300
  const uint8_t b[3] = {0x01, 0x02, 0x03};
  TEST_ASSERT_EQUAL_HEX32(0x0402, cksum_add(0, b, sizeof b));
  TEST_ASSERT_EQUAL_HEX16(0xfbfd, cksum_finish(cksum_add(0, b, sizeof b)));
  const uint8_t one[1] = {0xab};
  TEST_ASSERT_EQUAL_HEX32(0xab00, cksum_add(0, one, 1));
  TEST_ASSERT_EQUAL_HEX32(7, cksum_add(7, NULL, 0));
}

void test_cksum_carries_more_than_once(void)
{
  // 0xffff + 0xffff + 0x0001 = 0x1ffff; one fold gives 0x10000, which carries
  // again to 0x0001
  const uint8_t b[6] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
  uint32_t sum = cksum_add(0, b, sizeof b);
  TEST_ASSERT_EQUAL_HEX32(0x1ffff, sum);
  TEST_ASSERT_EQUAL_HEX16(0xfffe, cksum_finish(sum));
  TEST_ASSERT_EQUAL_HEX16(0xffff, cksum_finish(0));
  TEST_ASSERT_EQUAL_HEX16(0x0000, cksum_finish(0xffff));
}

void test_ipv4_header_cksum_ok(void)
{
  TEST_ASSERT_TRUE(ipv4_header_cksum_ok(TCP_SYN + IP_OFF, 20));
  uint8_t b[20];
  memcpy(b, TCP_SYN + IP_OFF, sizeof b);
  b[8] = 0x3f; // change the TTL without fixing the checksum
  TEST_ASSERT_FALSE(ipv4_header_cksum_ok(b, sizeof b));
}

void test_transport_cksum(void)
{
  ipv4_header ip;

  TEST_ASSERT_TRUE(parse_ipv4(TCP_SYN_OPTIONS + IP_OFF, 52, false, &ip));
  TEST_ASSERT_EQUAL_HEX16(0, transport_cksum(&ip, TCP_SYN_OPTIONS + 34, 32));

  TEST_ASSERT_TRUE(parse_ipv4(UDP_HELLO + IP_OFF, 33, false, &ip));
  // 13 bytes: the checksum runs over an odd number of bytes
  TEST_ASSERT_EQUAL_HEX16(0, transport_cksum(&ip, UDP_HELLO + 34, 13));

  uint8_t seg[13];
  memcpy(seg, UDP_HELLO + 34, sizeof seg);
  seg[12] = 'O';
  TEST_ASSERT_NOT_EQUAL(0, transport_cksum(&ip, seg, sizeof seg));
}

void test_format_mac(void)
{
  char s[MAC_STR_LEN];
  const uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  format_mac(mac, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f", s);
  const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  format_mac(bcast, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("ff:ff:ff:ff:ff:ff", s);
}

void test_format_ipv4(void)
{
  char s[IPV4_STR_LEN];
  const uint8_t zero[4] = {0, 0, 0, 0};
  const uint8_t bcast[4] = {255, 255, 255, 255};
  const uint8_t host[4] = {68, 85, 2, 101};
  format_ipv4(zero, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", s);
  format_ipv4(bcast, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", s);
  format_ipv4(host, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", s);
}

void test_format_tcp_flags(void)
{
  char s[TCP_FLAGS_STR_LEN];
  format_tcp_flags(0, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("none", s);
  format_tcp_flags(TCP_FLAG_SYN, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("S", s);
  format_tcp_flags(TCP_FLAG_SYN | TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("S.", s);
  format_tcp_flags(TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING(".", s);
  format_tcp_flags(TCP_FLAG_PSH | TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("P.", s);
  format_tcp_flags(TCP_FLAG_FIN | TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("F.", s);
  format_tcp_flags(TCP_FLAG_RST, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("R", s);
  format_tcp_flags(TCP_FLAG_URG, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("U", s);
  format_tcp_flags(TCP_FLAG_ECE, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("E", s);
  format_tcp_flags(TCP_FLAG_CWR, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("W", s);
  format_tcp_flags(0xff, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", s);
}

/* ======================================================================== */
/* Layer 3: decode_frame                                                    */
/* ======================================================================== */

void test_decode_ethernet(void)
{
  expect_line(TCP_SYN, 13, 13, "malformed Ethernet");

  uint8_t f[60] = {0};
  f[12] = 0x86;
  f[13] = 0xdd;
  expect_line(f, sizeof f, sizeof f, "Ethernet type=0x86dd");
  f[12] = 0x00;
  f[13] = 0x26;
  expect_line(f, sizeof f, sizeof f, "Ethernet type=0x0026");
}

void test_decode_arp(void)
{
  expect_line(ARP_REQUEST, sizeof ARP_REQUEST, sizeof ARP_REQUEST,
              "ARP request who-has 68.85.2.1 tell 68.85.2.101");
  expect_line(ARP_REPLY, sizeof ARP_REPLY, sizeof ARP_REPLY,
              "ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f");

  uint8_t f[sizeof ARP_REQUEST];
  memcpy(f, ARP_REQUEST, sizeof f);
  f[21] = 3;
  expect_line(f, sizeof f, sizeof f, "ARP op=3");

  expect_line(ARP_REQUEST, 41, 41, "malformed ARP");
  f[18] = 8; // hardware address length 8
  expect_line(f, sizeof f, sizeof f, "malformed ARP");
}

void test_decode_ipv4_lines(void)
{
  uint8_t f[sizeof UDP_HELLO];

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF] = 0x65;
  expect_line(f, sizeof f, sizeof f, "malformed IPv4");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 11] ^= 0x01; // break the header checksum
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 6] = 0x20; // more fragments
  fix_ipv4_cksum(f);
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 7] = 0xb9; // fragment offset
  fix_ipv4_cksum(f);
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 9] = 1; // ICMP
  fix_ipv4_cksum(f);
  expect_line(f, sizeof f, sizeof f, "IPv4 10.0.0.1 > 10.0.0.2 proto=1");

  // the header checksum is checked before the fragment fields
  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 6] = 0x20;
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum");
}

void test_decode_tcp(void)
{
  expect_line(TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=0 cksum=ok");
  expect_line(TCP_SYN_OPTIONS, sizeof TCP_SYN_OPTIONS, sizeof TCP_SYN_OPTIONS,
              "TCP 68.85.2.101:49152 > 64.233.169.105:80 [S] seq=3127851020 "
              "ack=0 win=64240 len=0 cksum=ok");
}

void test_decode_tcp_padding_is_not_payload(void)
{
  // a 60 byte frame with 6 bytes of Ethernet padding has no payload
  expect_line(TCP_PADDED, sizeof TCP_PADDED, sizeof TCP_PADDED,
              "TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=2215467234 "
              "ack=3127851098 win=1050 len=0 cksum=ok");
}

void test_decode_tcp_no_flags(void)
{
  uint8_t f[sizeof TCP_SYN];
  memcpy(f, TCP_SYN, sizeof f);
  f[34 + 13] = 0;
  fix_l4_cksum(f, sizeof f);
  expect_line(f, sizeof f, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=1 ack=0 win=1024 "
              "len=0 cksum=ok");
}

void test_decode_tcp_bad_and_partial(void)
{
  // the SYN with 4 bytes of payload added
  uint8_t f[sizeof TCP_SYN + 4];
  memcpy(f, TCP_SYN, sizeof TCP_SYN);
  memcpy(f + sizeof TCP_SYN, "data", 4);
  f[IP_OFF + 3] = 44; // total length 40 + 4
  fix_ipv4_cksum(f);
  fix_l4_cksum(f, sizeof f);
  expect_line(f, sizeof f, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=4 cksum=ok");

  // cut by the snaplen: the length still comes from the headers
  expect_line(f, sizeof f - 2, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=4 cksum=partial");

  f[sizeof f - 1] ^= 0xff;
  expect_line(f, sizeof f, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=4 cksum=bad");
}

void test_decode_tcp_malformed(void)
{
  uint8_t f[sizeof TCP_SYN];

  memcpy(f, TCP_SYN, sizeof f);
  f[34 + 12] = 0x40; // data offset 4
  expect_line(f, sizeof f, sizeof f, "malformed TCP");

  f[34 + 12] = 0xf0; // data offset 15
  expect_line(f, sizeof f, sizeof f, "malformed TCP");

  // total length 30 leaves only 10 bytes of segment
  memcpy(f, TCP_SYN, sizeof f);
  f[IP_OFF + 3] = 30;
  fix_ipv4_cksum(f);
  expect_line(f, 44, 44, "malformed TCP");

  // snaplen cut inside the TCP header
  expect_line(TCP_SYN, 40, sizeof TCP_SYN, "malformed TCP");
}

void test_decode_udp(void)
{
  expect_line(UDP_HELLO, sizeof UDP_HELLO, sizeof UDP_HELLO,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok");

  // IHL 7: the UDP header starts 28 bytes into the datagram
  expect_line(UDP_IP_OPTIONS, sizeof UDP_IP_OPTIONS, sizeof UDP_IP_OPTIONS,
              "UDP 68.85.2.101:41337 > 64.233.169.105:33434 len=32 cksum=ok");

  uint8_t f[sizeof UDP_HELLO];
  memcpy(f, UDP_HELLO, sizeof f);
  f[40] = 0;
  f[41] = 0;
  expect_line(f, sizeof f, sizeof f,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none");

  memcpy(f, UDP_HELLO, sizeof f);
  f[46] = 'O';
  expect_line(f, sizeof f, sizeof f,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=bad");

  expect_line(UDP_HELLO, 44, sizeof UDP_HELLO,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=partial");
}

void test_decode_udp_with_padding(void)
{
  // the same datagram padded out to the 60 byte Ethernet minimum
  uint8_t f[60] = {0};
  memcpy(f, UDP_HELLO, sizeof UDP_HELLO);
  expect_line(f, sizeof f, sizeof f,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok");
}

void test_decode_udp_malformed(void)
{
  uint8_t f[sizeof UDP_HELLO];

  memcpy(f, UDP_HELLO, sizeof f);
  f[39] = 4; // UDP length 4
  expect_line(f, sizeof f, sizeof f, "malformed UDP");

  f[39] = 200; // UDP length past the IPv4 payload
  expect_line(f, sizeof f, sizeof f, "malformed UDP");

  // total length 25 leaves only 5 bytes of datagram
  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 3] = 25;
  fix_ipv4_cksum(f);
  expect_line(f, 39, 39, "malformed UDP");
}

void test_decode_frame_flow_obs(void)
{
  char line[LINE_LEN];
  flow_obs obs;

  decode_frame(TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN, line, sizeof line,
               &obs);
  TEST_ASSERT_TRUE(obs.valid);
  TEST_ASSERT_EQUAL_UINT8(6, obs.proto);
  TEST_ASSERT_EQUAL_UINT16(5000, obs.sport);
  TEST_ASSERT_EQUAL_UINT16(80, obs.dport);
  const uint8_t src[4] = {10, 0, 0, 1};
  const uint8_t dst[4] = {10, 0, 0, 2};
  TEST_ASSERT_EQUAL_MEMORY(src, obs.src, 4);
  TEST_ASSERT_EQUAL_MEMORY(dst, obs.dst, 4);

  decode_frame(UDP_HELLO, sizeof UDP_HELLO, sizeof UDP_HELLO, line,
               sizeof line, &obs);
  TEST_ASSERT_TRUE(obs.valid);
  TEST_ASSERT_EQUAL_UINT8(17, obs.proto);

  // frames without a TCP or UDP line are not flows
  decode_frame(ARP_REQUEST, sizeof ARP_REQUEST, sizeof ARP_REQUEST, line,
               sizeof line, &obs);
  TEST_ASSERT_FALSE(obs.valid);
  decode_frame(TCP_SYN, 40, sizeof TCP_SYN, line, sizeof line, &obs);
  TEST_ASSERT_FALSE(obs.valid);
}

/* ======================================================================== */
/* Layer 3: time, flows and the report                                      */
/* ======================================================================== */

void test_format_elapsed(void)
{
  char s[ELAPSED_STR_LEN];
  format_elapsed(1791129600, 0, 1791129600, 0, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.000000", s);
  format_elapsed(1791129600, 0, 1791129600, 21101, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.021101", s);
  format_elapsed(1791129600, 0, 1791129601, 205236, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("1.205236", s);
  // the microseconds borrow from the seconds
  format_elapsed(10, 900000, 11, 100000, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.200000", s);
  // a frame stamped before the first one
  format_elapsed(10, 500, 10, 0, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("-0.000500", s);
  format_elapsed(12, 0, 10, 250000, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("-1.750000", s);
}

static flow_obs make_obs(uint8_t proto, uint8_t s_last, uint16_t sport,
                         uint8_t d_last, uint16_t dport)
{
  flow_obs o;
  memset(&o, 0, sizeof o);
  o.valid = true;
  o.proto = proto;
  o.src[0] = 10;
  o.src[3] = s_last;
  o.dst[0] = 10;
  o.dst[3] = d_last;
  o.sport = sport;
  o.dport = dport;
  return o;
}

void test_flow_table_both_directions(void)
{
  flow_table t;
  flow_table_init(&t);
  TEST_ASSERT_EQUAL_size_t(0, t.count);

  flow_obs ab = make_obs(6, 1, 5000, 2, 80);
  flow_obs ba = make_obs(6, 2, 80, 1, 5000);
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 54));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ba, 60));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 100));

  TEST_ASSERT_EQUAL_size_t(1, t.count);
  TEST_ASSERT_EQUAL_UINT64(3, t.items[0].packets);
  TEST_ASSERT_EQUAL_UINT64(214, t.items[0].bytes);
  // side A is the source of the first packet
  TEST_ASSERT_EQUAL_UINT8(1, t.items[0].a_ip[3]);
  TEST_ASSERT_EQUAL_UINT16(5000, t.items[0].a_port);

  flow_table_free(&t);
  TEST_ASSERT_NULL(t.items);
  TEST_ASSERT_EQUAL_size_t(0, t.count);
}

void test_flow_table_keeps_flows_apart(void)
{
  flow_table t;
  flow_table_init(&t);

  flow_obs tcp = make_obs(6, 1, 5000, 2, 80);
  flow_obs udp = make_obs(17, 1, 5000, 2, 80);
  flow_obs other_port = make_obs(6, 1, 5001, 2, 80);
  flow_obs other_host = make_obs(6, 3, 5000, 2, 80);
  flow_obs half_match = make_obs(6, 2, 80, 1, 5001);
  TEST_ASSERT_TRUE(flow_table_add(&t, &tcp, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_port, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_host, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &half_match, 1));
  TEST_ASSERT_EQUAL_size_t(4, t.count);
  TEST_ASSERT_EQUAL_UINT64(2, t.items[2].packets);

  flow_table_free(&t);
}

void test_flow_table_grows(void)
{
  flow_table t;
  flow_table_init(&t);
  for (uint16_t i = 0; i < 20; i++)
  {
    flow_obs o = make_obs(17, 1, (uint16_t)(1000 + i), 2, 53);
    TEST_ASSERT_TRUE(flow_table_add(&t, &o, 100));
  }
  TEST_ASSERT_EQUAL_size_t(20, t.count);
  TEST_ASSERT_TRUE(t.cap >= 20);
  TEST_ASSERT_EQUAL_UINT16(1019, t.items[19].a_port);
  flow_table_free(&t);
}

void test_flow_table_print(void)
{
  flow_table t;
  flow_table_init(&t);
  flow_obs udp = make_obs(17, 1, 5000, 2, 6000);
  flow_obs tcp = make_obs(6, 1, 5000, 2, 80);
  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 47));
  TEST_ASSERT_TRUE(flow_table_add(&t, &tcp, 54));

  FILE *out = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  flow_table_print(&t, out);
  char *text = slurp(out);
  TEST_ASSERT_EQUAL_STRING(
      "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n"
      "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n",
      text);
  free(text);
  fclose(out);
  flow_table_free(&t);
}

static void build_small_capture(pcap_buf *b, bool be)
{
  pb_init(b, be);
  pb_add(b, 1000, 500000, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);
  pb_add(b, 1000, 600000, ARP_REQUEST, sizeof ARP_REQUEST,
         sizeof ARP_REQUEST);
  pb_add(b, 1001, 100000, UDP_HELLO, sizeof UDP_HELLO, sizeof UDP_HELLO);
}

static const char SMALL_REPORT[] =
    "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
    "len=0 cksum=ok\n"
    "2 0.100000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n"
    "3 0.600000 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok\n"
    "\n"
    "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n"
    "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n";

static void check_report(const pcap_buf *b, bool summary_only,
                         int expected_status, const char *expected_out,
                         const char *expected_err)
{
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  TEST_ASSERT_EQUAL_INT(expected_status,
                        run_report(b->buf, b->len, summary_only, out, err));
  char *out_text = slurp(out);
  char *err_text = slurp(err);
  TEST_ASSERT_EQUAL_STRING(expected_out, out_text);
  TEST_ASSERT_EQUAL_STRING(expected_err, err_text);
  free(out_text);
  free(err_text);
  fclose(out);
  fclose(err);
}

void test_run_report(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  check_report(&b, false, 0, SMALL_REPORT, "");
  build_small_capture(&b, true);
  check_report(&b, false, 0, SMALL_REPORT, "");
}

void test_run_report_summary_only(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  check_report(&b, true, 0,
               "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n"
               "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n",
               "");
}

void test_run_report_empty_capture(void)
{
  pcap_buf b;
  pb_init(&b, false);
  check_report(&b, false, 0, "\n", "");
}

void test_run_report_truncated_record(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  b.len -= 10;
  // frames before the problem are printed, then no summary
  check_report(
      &b, false, 2,
      "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 "
      "win=1024 len=0 cksum=ok\n"
      "2 0.100000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n",
      "myapp: frame 3: record data runs past the end of the file\n");
  check_report(&b, true, 2, "",
               "myapp: frame 3: record data runs past the end of the file\n");
}

void test_run_report_bad_file_header(void)
{
  pcap_buf b;
  pb_header(&b, false, 2, 101);
  check_report(&b, false, 2, "",
               "myapp: file header: unsupported link type (expected 1, "
               "Ethernet)\n");
}

/* ======================================================================== */
/* The course captures                                                      */
/* ======================================================================== */

static const char DAY_FLOWS[] =
    "UDP 0.0.0.0:68 <> 255.255.255.255:67 packets=2 bytes=684\n"
    "UDP 68.85.2.1:67 <> 255.255.255.255:68 packets=2 bytes=684\n"
    "UDP 68.85.2.101:51334 <> 68.87.71.226:53 packets=2 bytes=164\n"
    "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"
    "UDP 68.85.2.101:41337 <> 64.233.169.105:33434 packets=1 bytes=82\n";

void test_capture_malformed_matches_expected(void)
{
  int status;
  char *err;
  char *out = report_file("malformed.pcap", false, &status, &err);
  size_t len;
  char *expected = (char *)load_file("malformed.txt", &len);
  expected[len] = '\0';

  TEST_ASSERT_EQUAL_INT(0, status);
  TEST_ASSERT_EQUAL_STRING(expected, out);
  TEST_ASSERT_EQUAL_STRING("", err);
  free(expected);
  free(out);
  free(err);
}

void test_capture_byte_orders_match(void)
{
  int s_le;
  int s_be;
  char *e_le;
  char *e_be;
  char *le = report_file("day-in-the-life.pcap", false, &s_le, &e_le);
  char *be = report_file("day-in-the-life-be.pcap", false, &s_be, &e_be);

  TEST_ASSERT_EQUAL_INT(0, s_le);
  TEST_ASSERT_EQUAL_INT(0, s_be);
  TEST_ASSERT_EQUAL_STRING(le, be);
  // spot checks against the stretch of the HTTP exchange in the assignment
  TEST_ASSERT_NOT_NULL(strstr(le, "7 0.021101 ARP reply 68.85.2.1 is-at "
                                  "00:22:5f:4d:5e:6f\n"));
  TEST_ASSERT_NOT_NULL(
      strstr(le, "13 0.068790 TCP 68.85.2.101:49152 > 64.233.169.105:80 [P.] "
                 "seq=3127851021 ack=2215467234 win=502 len=77 cksum=ok\n"));
  TEST_ASSERT_NOT_NULL(strstr(le, DAY_FLOWS));
  free(le);
  free(be);
  free(e_le);
  free(e_be);
}

void test_capture_summary_only(void)
{
  int status;
  char *err;
  char *out = report_file("day-in-the-life.pcap", true, &status, &err);
  TEST_ASSERT_EQUAL_INT(0, status);
  TEST_ASSERT_EQUAL_STRING(DAY_FLOWS, out);
  free(out);
  free(err);
}

void test_capture_snaplen(void)
{
  int status;
  char *err;
  char *out = report_file("snaplen.pcap", true, &status, &err);
  // original lengths, so the flows match the full capture exactly
  TEST_ASSERT_EQUAL_INT(0, status);
  TEST_ASSERT_EQUAL_STRING(DAY_FLOWS, out);
  free(out);
  free(err);

  out = report_file("snaplen.pcap", false, &status, &err);
  TEST_ASSERT_NOT_NULL(
      strstr(out, "15 0.097004 TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] "
                  "seq=2215467234 ack=3127851098 win=1050 len=1460 "
                  "cksum=partial\n"));
  free(out);
  free(err);
}

void test_capture_truncated(void)
{
  int status;
  char *err;
  char *out = report_file("truncated.pcap", false, &status, &err);
  TEST_ASSERT_EQUAL_INT(2, status);
  TEST_ASSERT_EQUAL_STRING(
      "myapp: frame 13: record data runs past the end of the file\n", err);

  // twelve frame lines and nothing after them
  size_t lines = 0;
  for (const char *p = out; *p; p++)
  {
    lines += *p == '\n';
  }
  TEST_ASSERT_EQUAL_size_t(12, lines);
  TEST_ASSERT_NULL(strstr(out, "packets="));
  free(out);
  free(err);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_pcap_little_endian);
  RUN_TEST(test_pcap_big_endian);
  RUN_TEST(test_pcap_cut_inside_file_header);
  RUN_TEST(test_pcap_pcapng);
  RUN_TEST(test_pcap_bad_magic);
  RUN_TEST(test_pcap_bad_version);
  RUN_TEST(test_pcap_bad_linktype);
  RUN_TEST(test_pcap_no_records);
  RUN_TEST(test_pcap_cut_inside_record_header);
  RUN_TEST(test_pcap_cut_inside_record_data);
  RUN_TEST(test_pcap_huge_caplen_does_not_wrap);
  RUN_TEST(test_pcap_caplen_greater_than_origlen);
  RUN_TEST(test_pcap_strerror);

  RUN_TEST(test_parse_ethernet);
  RUN_TEST(test_parse_arp);
  RUN_TEST(test_parse_arp_malformed);
  RUN_TEST(test_parse_ipv4);
  RUN_TEST(test_parse_ipv4_with_options);
  RUN_TEST(test_parse_ipv4_fragment_fields);
  RUN_TEST(test_parse_ipv4_malformed);
  RUN_TEST(test_parse_ipv4_total_length_and_snaplen);
  RUN_TEST(test_parse_tcp);
  RUN_TEST(test_parse_tcp_malformed);
  RUN_TEST(test_parse_udp);
  RUN_TEST(test_parse_udp_malformed);
  RUN_TEST(test_cksum_rfc1071_example);
  RUN_TEST(test_cksum_odd_length);
  RUN_TEST(test_cksum_carries_more_than_once);
  RUN_TEST(test_ipv4_header_cksum_ok);
  RUN_TEST(test_transport_cksum);
  RUN_TEST(test_format_mac);
  RUN_TEST(test_format_ipv4);
  RUN_TEST(test_format_tcp_flags);

  RUN_TEST(test_decode_ethernet);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_ipv4_lines);
  RUN_TEST(test_decode_tcp);
  RUN_TEST(test_decode_tcp_padding_is_not_payload);
  RUN_TEST(test_decode_tcp_no_flags);
  RUN_TEST(test_decode_tcp_bad_and_partial);
  RUN_TEST(test_decode_tcp_malformed);
  RUN_TEST(test_decode_udp);
  RUN_TEST(test_decode_udp_with_padding);
  RUN_TEST(test_decode_udp_malformed);
  RUN_TEST(test_decode_frame_flow_obs);

  RUN_TEST(test_format_elapsed);
  RUN_TEST(test_flow_table_both_directions);
  RUN_TEST(test_flow_table_keeps_flows_apart);
  RUN_TEST(test_flow_table_grows);
  RUN_TEST(test_flow_table_print);
  RUN_TEST(test_run_report);
  RUN_TEST(test_run_report_summary_only);
  RUN_TEST(test_run_report_empty_capture);
  RUN_TEST(test_run_report_truncated_record);
  RUN_TEST(test_run_report_bad_file_header);

  RUN_TEST(test_capture_malformed_matches_expected);
  RUN_TEST(test_capture_byte_orders_match);
  RUN_TEST(test_capture_summary_only);
  RUN_TEST(test_capture_snaplen);
  RUN_TEST(test_capture_truncated);
  return UNITY_END();
}

```

## Scripts Files
Report generated on 12/02/2026 at 22:03:53


---

## End of Report

SHA-256 Hash of the report: 2e3e1df05e5cd6365602fa7a86c0fe7663a4249f9dd641d32510755fe5ec5a3c

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: Jake-Gertz/cs425-p4
- The repository visibility is public.
- The workflow was triggered by Jake-Gertz
