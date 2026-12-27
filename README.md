# BinaryLab

A browser-based binary inspector, hex editor, and binary comparison tool. The parsing, byte search, numeric reads, edits, difference detection, aligned comparisons, string extraction, byte histograms, symbol table decoding, executable address mapping, relocation decoding, ELF dynamic linking inspection, PE resource decoding and WebAssembly disassembly execute in a standalone Blood WebAssembly module. A dedicated Web Worker owns the file buffers. All file reads and edits happen locally in the browser.

## Features

- Open any file up to 64 MiB, navigate offsets in hexadecimal or decimal, select ranges, and copy bytes as hexadecimal.
- Inspect ELF32 and ELF64 (little and big endian), PE32 and PE32+, core WebAssembly v1 section envelopes, and BPS patch headers and checksums. Unrecognized formats open as raw bytes. Region and header entries navigate directly to their file bytes.
- Browse ELF static and dynamic symbol tables, PE imports and exports, and WebAssembly imports and exports. Filter by name, module or category, select the encoded entry and jump to file-backed targets including WebAssembly function bodies.
- Map ELF virtual addresses and PE virtual addresses/RVAs to file offsets in both directions. Inspect loadable ranges, permissions, entry points, zero-filled memory, raw padding and overlapping mappings.
- Inspect ELF program interpreters, declared library dependencies, search paths, dynamic flags and table pointers. Decode dynamic symbols and relocations in sectionless images using PT_DYNAMIC and PT_LOAD.
- Inspect ELF REL, RELA and packed RELR relocation sections and PE image base relocations. Filter by type, symbol, table or target address, and select encoded records or file-backed relocation locations.
- Browse PE resource types, names and languages, inspect string tables and version information, preview manifests and download exact resource payloads.
- Disassemble core WebAssembly function bodies, including private and imported functions in the catalog, custom function names, local declarations, instruction operands, nested control depth and direct function references. Select instruction bytes or navigate between functions.
- Interpret selected bytes as signed and unsigned 8/16/32/64-bit integers, IEEE 754 floats, and ASCII, with selectable byte order.
- Search hexadecimal patterns or UTF-8 text in either loaded file, forwards or backwards. Hex patterns support whole-byte and nibble wildcards. Find all matches with exact counts, paginated results and byte previews.
- Preview and apply non-overlapping replacements or deletions in file A. A replacement batch is committed as one undoable edit, including variable-length replacements.
- Overwrite, insert, replace or delete bytes in file A. Undo and redo retain up to 128 edits and 8 MiB of patch data. Each edit is limited to 1 MiB. Export the entire modified file as a local download.
- Compare a second file at matching offsets, including unequal lengths. Navigate adjacent runs of differing bytes and inspect either file individually.
- Align two binaries into insertion, deletion and replacement ranges, preview paired byte ranges, navigate each side independently, and apply selected changes from B to A using the existing undo and redo history.
- Generate and apply [BPS binary patches](https://github.com/Alcaro/Flips/blob/master/bps_spec.md) between files. The generator uses matching byte runs, a bounded source block index and repeated target bytes. The decoder supports all four standard BPS actions and verifies source, target and patch CRC32 checksums.
- Analyze either file using byte frequencies, Shannon entropy, clickable entropy blocks, printable ASCII and zero-byte ratios, and a SHA-256 fingerprint calculated locally using Web Crypto.
- Extract printable ASCII strings, including ASCII-range characters encoded as UTF-16LE or UTF-16BE at aligned or unaligned offsets. Filter by a case-sensitive substring, set the minimum character count, and navigate directly to the full matching byte range. Results are paginated in groups of 64 with bounded 160-character previews.
- Keyboard navigation, dark/light themes, drag and drop, and a paged, virtualized hex view.

Structural inspection is intentionally bounded to the first 512 entries per table and does not perform executable loading or semantic validation. The by-offset comparison uses matching byte offsets. Insertions can shift subsequent differences. The entropy map uses at most 128 blocks, sized in multiples of 4 KiB, and uses the actual byte count for the final partial block. Entropy is measured in bits per byte, with a range of 0–8 for nonempty files. SHA-256 requires HTTPS or localhost. File contents are held in memory and disappear when the page is closed. Export a copy before leaving an edited file.

## Pattern search and replacement

Enter a pattern in the Find toolbar. Hex search accepts exact byte pairs and wildcard nibbles, for example `DE AD ?? B? ?F`. The two question marks match any byte, while `B?` and `?F` constrain the high or low nibble. Text search uses UTF-8. Exact patterns are limited to 1 MiB and masked patterns to 256 bytes.

Use **All** in the toolbar or **Search → Matches → Scan matches** to count and list every overlapping occurrence in either file. Results are paginated in groups of 64, with previews of up to 16 bytes and direct navigation to each matching range. The hex view highlights matches on the current results page.

For batch editing, select file A in the Search inspector and choose **Replace all**. Enter replacement bytes or UTF-8 text, or choose **Delete matches**. Preview the non-overlapping, left-to-right matches and resulting size, then apply the batch. Each batch supports up to 65,536 matches, with at most 1 MiB removed and 1 MiB inserted, while preserving the 64 MiB total file limit. Batch history stores the original matched bytes and offsets, and undo and redo reproduce the exact file contents. A preview becomes invalid when the underlying file changes.

## Aligned comparisons

Open two files and select **Compare → Aligned changes**. The Blood engine aligns equal byte runs using a bounded longest-common-subsequence pass for small gaps and block matching for larger shifts. Each change includes separate file offsets and lengths for A and B. Selecting a change highlights those ranges in the hex view and shows up to 32 bytes from each side. The hex view continues to display actual file offsets.

Use **Apply change to A** to replace the selected range in A with its corresponding bytes from B. Each applied change can be undone or redone. The existing 1 MiB individual-edit limit and 64 MiB total file limit apply to these operations. The comparison recalculates after each edit, and outdated selections are rejected by the worker.

Alignment reports are limited to 4,096 changes, with bounded computation for anchor searches and exact gap refinement. If the scan or change limit is reached, the remaining ranges are grouped in the final change. Nearby or ambiguous differences can also share a range. Every reported change sequence reproduces the exact target bytes when applied in descending source-offset order.

## Linkage inspection

Open **Structure → Symbols** for either loaded file. Choose all entries, imports, exports or other symbols, and optionally enter a case-sensitive substring of the displayed name or module. Select a symbol to highlight its encoded table entry. A **Target** button appears when the referenced bytes can be resolved within the file.

- [ELF](https://gabi.xinuos.com/v42/elf/05-symtab.html) supports section-backed static and dynamic symbol tables in both classes and byte orders, including extended section indexes and section-relative addresses in relocatable objects. When the section table is unavailable, PT_DYNAMIC supplies a dynamic symbol table whose count is derived from DT_HASH, DT_GNU_HASH or DT_SYMTABSZ. Dynamic externally visible definitions and undefined references are grouped as exports and imports. Static symbols and locally visible entries are grouped as other symbols.
- [PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) supports regular import lookup and address tables, named and ordinal imports, named and ordinal-only exports, aliases and forwarder strings. Addresses are resolved through file-backed sections.
- [WebAssembly](https://webassembly.github.io/spec/core/binary/modules.html) supports core import and export vectors for functions, tables, memories, globals and tags. Defined function exports can navigate to their encoded code bodies.

The worker scans at most 131,072 symbol entries, in pages of 64 matches. Displayed names are bounded to 256-byte previews. ELF and WebAssembly search the first 4,096 sections. PE RVA mapping uses the first 512 sections. Tables are read on demand and refreshed after edits.

## Executable address mapping

Open **Structure → Addresses** for either file. Resolve an unsigned address or file offset using decimal or `0x` hexadecimal notation. **Resolve entry point** looks up the encoded entry address. **Use selected offset** resolves the first selected byte in the inspected file. Select a result to jump to a byte or highlight the remaining contiguous file-backed span. The mapped range list also exposes each encoded header record and its available raw bytes.

- [ELF](https://gabi.xinuos.com/elf/08-pheader.html) uses the declared `PT_LOAD` program headers of executables and shared objects (ELF32 and ELF64, either byte order, including extended program counts). The map shows link-time virtual addresses and segment permissions. Relocatable ELF objects use section-relative values and have no loadable address map.
- [PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) maps the declared image headers and sections for PE32 and PE32+, including RVA zero in the headers. A preferred virtual address is the encoded image base plus its RVA. A section with zero virtual size uses its raw size for the range.

All overlapping matches are displayed. A file-backed match highlights actual bytes. Virtual bytes after the initialized data are labeled zero-filled, while truncated or invalid declared file ranges report missing bytes. PE raw bytes beyond the declared virtual size are identified as raw alignment padding with their corresponding address candidate. Other unmapped offsets, such as an overlay outside the image ranges, yield no match.

The Blood engine uses checked unsigned 64-bit arithmetic and hexadecimal strings to preserve exact address values across the WebAssembly boundary. Mapping is bounded to the first 512 ELF program headers or PE sections, plus PE image headers. It describes the on-disk declarations and does not simulate loading, relocation, ASLR or page-level protection. File edits and file replacement refresh the map.

## Executable relocations

Open **Structure → Relocations** for either file. Filter by a case-sensitive substring of the table, encoding, relocation type, symbol, target section or displayed address. Select a record to highlight its encoded bytes. A **Target** button selects a complete file-backed field when its width is known. A **Location** button selects the first byte for types whose field width is not decoded.

- [ELF](https://gabi.xinuos.com/elf/06-reloc.html) supports section-backed REL, RELA and RELR tables in ELF32 and ELF64, in either byte order. RELA addends are signed decimal strings and REL/RELR addends are identified as implicit. RELR bitmap words expand to individual locations while retaining the original encoded word offset. Symbol names come from the linked symbol and string tables. Relocatable files use section-relative target offsets; linked images use the referenced section or declared PT_LOAD ranges. Mnemonics cover common x86, x86-64, ARM, AArch64, RISC-V and MIPS relocation identifiers from the ELF ABI constants, with numeric identifiers for unknown types. The MIPS64 compound operation fields and SPARC64 type-data field are displayed separately. When the section table is unavailable, PT_DYNAMIC supplies DT_REL, DT_RELA, DT_RELR and DT_JMPREL ranges. Overlapping entry-aligned tables are decoded once. Compressed relocation sections remain outside the inspector.
- [PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-reloc-section-image-only) supports the image base relocation data directory, including ABSOLUTE padding entries, HIGH, LOW, HIGHLOW, paired HIGHADJ and DIR64 records, and machine-specific type labels. Entries show target RVAs and the paired signed low word for HIGHADJ. Ambiguous or missing file-backed targets cannot be selected.

The decoder inspects records without applying relocations or executing a file. It bounds scans to the first 4,096 ELF sections, 131,072 encoded records and 131,072 expanded entries, in pages of 64 matching relocations. Malformed sections, relocation blocks and unresolved symbols are reported with warnings. Changes to either loaded file refresh the inspector.

## ELF dynamic linking

Open **Structure → Dynamic** for ELF executables or shared objects. The inspector reads the file-backed PT_DYNAMIC array through its DT_NULL terminator, independently of the section table. The program interpreter comes from PT_INTERP. Choose **Libraries / names**, **Search paths**, **Addresses**, **Flags** or **Other values**, and optionally filter by a case-sensitive substring of the tag, encoded value or decoded detail. Library names and search paths come from DT_STRTAB/DT_STRSZ. Select a row to highlight its encoded dynamic record, or use its target button to select available string bytes or mapped pointer targets.

The [ELF dynamic linking format](https://gabi.xinuos.com/elf/08-dynamic.html) defines DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH, DT_FLAGS and the table addresses and sizes. The inspector also recognizes common GNU dynamic tags and flag bits. It displays the declared names and paths in file order, without resolving the installed libraries or executing the dynamic linker.

For sectionless images, the Symbols view uses DT_SYMTAB/DT_SYMENT and a validated symbol count from DT_SYMTABSZ, the System V hash table or [GNU hash buckets and chains](https://sourceware.org/pipermail/binutils/2006-October/049450.html). The Relocations view uses the dynamic relocation table address, size and entry-size tags, retaining numeric symbol indexes if names are unavailable. File locations must resolve through unambiguous PT_LOAD mappings. Dynamic records are limited to 4,096 tags in pages of 64, program headers to 512, and GNU hash bucket and chain scans to 131,072 entries. Incomplete PT_DYNAMIC arrays can be inspected but cannot drive sectionless symbol or relocation decoding.

## PE resources

Open **Structure → Resources** for a PE32 or PE32+ image in either file slot. The inspector walks the [PE resource directory](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-rsrc-section), preserving named and numeric type/name/language entries, including Unicode names. Filter by a common resource type or a case-sensitive substring of the displayed path. Select a leaf to view its RVA, declared size, code page, encoded directory entry and data entry.

**Select payload** highlights the complete file-backed bytes. **Download resource** exports those exact bytes as a local download, including empty resources. Missing, truncated or conflicting RVA mappings remain visible but cannot be downloaded. Icons, images and other binary resources have a bounded byte preview and can be extracted in their original encoded format.

- [String-table resources](https://learn.microsoft.com/en-us/windows/win32/menurc/resource-types) decode the 16 counted UTF-16LE strings and calculate the individual string IDs for numeric blocks.
- [Version resources](https://learn.microsoft.com/en-us/windows/win32/menurc/vs-versioninfo) decode fixed file and product versions, flags, nested string fields and language/code-page translation pairs.
- Manifest and HTML resources display bounded plain-text previews, with UTF-8/UTF-16 byte-order-mark handling and UTF-16 XML-prefix detection. Embedded markup is displayed as text.

The tree traversal detects directory cycles and is limited to eight levels, 131,072 directory entries and 131,072 leaves, with pages of 64 matching resources. Named path components use 128 UTF-16-unit previews. Version decoding is bounded to 512 records and 128 displayed fields. Text previews contain up to 16 KiB, byte previews up to 256 bytes, and decoded string values use bounded character previews. The extracted payload itself is complete. Resource sessions are invalidated when either file is replaced or edited.

## WebAssembly code

Open **Structure → WASM code** for either file, or select **Open function** on a WebAssembly function entry in Symbols. The catalog displays function indices, type indices, import declarations and file-backed code bodies. Export names and the function-name subsection of the optional custom name section label functions. Filter by a case-sensitive substring of the displayed name or index.

Open a defined function to inspect its local declarations and instruction stream. Select an instruction to highlight its encoded bytes, or open a referenced function from a direct call, tail call or `ref.func` instruction. Imported functions display their import record. Instruction addresses are absolute file offsets. Memory alignment operands are shown as exponents, and floating-point constants retain their exact encoded bits.

The Blood decoder reads the [WebAssembly binary instruction format](https://webassembly.github.io/spec/core/binary/instructions.html), including scalar and control instructions, references and GC, bulk memory, SIMD and relaxed SIMD, atomics, memory64 and multi-memory operands, and exception instructions. Opcode assignments were cross-checked against the [WABT opcode table](https://github.com/WebAssembly/wabt/blob/main/include/wabt/opcode.def). Decoding is structural and never executes the uploaded module or validates its operand stack or type system. Unsupported opcodes, malformed immediates and truncated bodies end the listing with an offset-specific warning.

The catalog is bounded to 131,072 functions and the first 4,096 sections, with 64 results per page. Code pages contain up to 128 instructions, retaining the control nesting depth between pages. Local and instruction operand vectors are bounded to 65,536 entries, with previews of up to 128 local groups and 16 vector operands. File changes invalidate instruction sessions and refresh the catalog.

## Binary patches

Open both files and select the Compare panel. Choose **A → B** or **B → A** and use **Download BPS patch** to generate a patch from the current source bytes to the current target bytes.

To apply a patch, open its exact source as file A and select **Apply BPS to A**. After source, patch and target verification, BinaryLab opens the patched output as file B. You can compare the result and download it with **Export B**. An unsuccessful application preserves both loaded files.

Source and target files are limited to 64 MiB each, and imported BPS patches to 65 MiB. The engine supports optional BPS metadata and validates transfer ranges and declared lengths before copying bytes. When opened in the hex editor, a BPS file exposes its header, metadata, encoded action stream and CRC32 footer.

## Build locally

Requires [Blood 0.0.23](https://github.com/anomalyco/blood/releases/tag/v0.0.23), wasm-ld (tested with LLVM 21), Bash, and Node.js 24 for tests. The Blood compiler is pre-alpha, so the exact version is pinned.

Install the official Blood release into `.toolchain/blood/` (or put `blood` on PATH). The Linux x86_64 archive SHA-256 is `22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a`. Verify the archive before extraction. On Ubuntu, LLVM's `lld-21` package can be installed using the system package manager, or downloaded with `apt download lld-21` and extracted into `.toolchain/lld/` using `dpkg-deb -x` to avoid changing system packages.

```sh
npm ci
npm run build
npm test
npx playwright install chromium
npm run test:browser
python3 -m http.server 8080 --bind 127.0.0.1 --directory dist
```

Open http://127.0.0.1:8080. The browser test starts its own temporary server by default; set `BINARYLAB_TEST_URL` to verify a deployed instance.

Keyboard shortcuts: Ctrl/Cmd+O opens a file, Ctrl/Cmd+F focuses search, Ctrl/Cmd+S exports. Ctrl/Cmd+Z and Ctrl/Cmd+Shift+Z undo and redo outside text fields. Use arrow keys, Page Up/Down, Home/End, and Shift for byte selection in the hex view.

## Architecture

- `engine/core.blood` — bounded byte operations and WebAssembly exports.
- `engine/formats.blood` — structural decoding and JSON reports.
- `engine/analysis.blood` — bounded byte histograms and string extraction.
- `engine/patches.blood` — checked BPS delta encoding, decoding and CRC32 verification.
- `engine/matching.blood` — bounded shared block matching for BPS and aligned comparisons.
- `engine/alignment.blood` — exact small-gap comparison and bounded anchor matching.
- `engine/search.blood` — linear exact and masked scans, match paging and bounded batch byte replacement.
- `engine/symbols.blood` — bounded symbol pagination and filtering.
- `engine/elf_symbols.blood`, `engine/pe_symbols.blood`, `engine/wasm_symbols.blood` — format-specific linkage and file-backed address resolution.
- `engine/elf_dynamic.blood`, `engine/dynamic_report.blood`, `engine/dynamic_symbols.blood`, `engine/dynamic_relocations.blood` — ELF dynamic tag parsing and sectionless linker metadata.
- `engine/pe_resources.blood`, `engine/resource_details.blood` — bounded resource tree traversal and string/version decoding.
- `engine/addresses.blood` — checked ELF and PE image ranges and bidirectional address resolution.
- `engine/relocations.blood`, `engine/elf_relocations.blood`, `engine/pe_relocations.blood`, `engine/relocation_types.blood` — bounded relocation inspection and architecture-specific identifiers.
- `engine/wasm_functions.blood`, `engine/wasm_code.blood`, `engine/wasm_opcodes.blood` — bounded function catalog, instruction decoding and opcode assignments.
- `web/engine.js` — typed WebAssembly memory and ABI adapter.
- `web/engine-worker.js` — persistent file buffers, serialized operations and bounded edit history.
- `web/app.js` — browser interactions, virtual rendering and presentation.
- `web/analysis.js` — entropy maps, byte frequencies, fingerprints and string navigation.
- `web/symbols.js` — symbol filtering, pagination and navigation.
- `web/addresses.js` — address lookups, image ranges and byte navigation.
- `web/relocations.js` — relocation filtering, paging and byte navigation.
- `web/dynamic.js` — dynamic tags, interpreter and dependency navigation.
- `web/resources.js` — resource catalog, previews, field navigation and payload downloads.
- `web/wasm-code.js` — function catalog, instruction pages and direct function navigation.
- `web/alignment.js` — aligned change previews, navigation and selective application.
- `web/patterns.js` and `web/search.js` — pattern parsing, all-match results and replacement previews.
- `tests/` — tests against the compiled WebAssembly and browser end-to-end workflows.

There is no application server, database, upload endpoint, telemetry, or external runtime dependency. The WebAssembly module has no host imports. The build outputs static files in `dist/`.

## Deployment

The production configuration at `deploy/nginx/binary.micutu.com.conf` serves the static build behind the existing Cloudflare Tunnel using a dedicated origin certificate. The wildcard tunnel routes HTTPS to local Nginx and the ACME challenge to the existing HTTP webroot. The application does not require a separate service or listening port.

Publish a verified build under `/var/www/binarylab/releases/<revision>/` and atomically update `/var/www/binarylab/current` to that directory. Nginx serves the current symlink and sets a restrictive Content Security Policy and `Cache-Control: public, no-cache, no-transform` to prevent edge script injection. Verify `nginx -t` before activating configuration changes. Roll back by pointing the symlink at the previous verified release.

```sh
BINARYLAB_TEST_URL=https://binary.micutu.com npm run test:browser
```
