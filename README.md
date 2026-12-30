# BinaryLab

A browser-based binary inspector, hex editor, and binary comparison tool. The parsing, byte search, numeric reads, edits, difference detection, aligned comparisons, string extraction, byte histograms, symbol table decoding, executable address mapping, relocation decoding, ELF dynamic linking inspection, PE resource decoding and WebAssembly disassembly execute in a standalone Blood WebAssembly module. Native x86-64 and ARM64 instruction decoding, basic-block construction and embedded DWARF catalog decoding run in a second, lazily loaded WebAssembly module built with Rust, iced-x86, yaxpeax-arm, gimli and object. A dedicated Web Worker owns the file buffers. All file reads and edits happen locally in the browser.

## Features

- Open any file up to 64 MiB, navigate offsets in hexadecimal or decimal, select ranges, and copy bytes as hexadecimal.
- Inspect ELF32 and ELF64 (little and big endian), PE32 and PE32+, thin 32/64-bit Mach-O and universal architecture tables, core WebAssembly v1 section envelopes, and BPS patch headers and checksums. Unrecognized formats open as raw bytes. Region and header entries navigate directly to their file bytes.
- Browse ELF static and dynamic symbol tables, PE and Mach-O imports and exports, and WebAssembly imports and exports. Filter by name, module or category, select the encoded entry and jump to file-backed targets including WebAssembly function bodies.
- Map ELF virtual addresses and PE virtual addresses/RVAs to file offsets in both directions. Inspect loadable ranges, permissions, entry points, zero-filled memory, raw padding and overlapping mappings.
- Inspect ELF program interpreters, declared library dependencies, search paths, dynamic flags and table pointers. Decode dynamic symbols and relocations in sectionless images using PT_DYNAMIC and PT_LOAD.
- Inspect ELF REL, RELA and packed RELR relocation sections and PE image base relocations. Filter by type, symbol, table or target address, and select encoded records or file-backed relocation locations.
- Browse PE resource types, names and languages, inspect string tables and version information, preview manifests and download exact resource payloads.
- Disassemble x86-64 and ARM64 ELF executables/shared objects, AMD64 and ARM64 PE32+ images, linked x86-64 and ARM64 Mach-O images and raw bytes, with linear and reachable-path analysis, symbol annotations, direct branch/call targets, static string references, a navigable basic-block control-flow graph and analysis exports.
- Disassemble core WebAssembly function bodies, including private and imported functions in the catalog, custom function names, local declarations, instruction operands, nested control depth and direct function references. Select instruction bytes or navigate between functions.
- Interpret selected bytes as signed and unsigned 8/16/32/64-bit integers, IEEE 754 floats, and ASCII, with selectable byte order.
- Search hexadecimal patterns or UTF-8 text in either loaded file, forwards or backwards. Hex patterns support whole-byte and nibble wildcards. Find all matches with exact counts, paginated results and byte previews.
- Preview and apply non-overlapping replacements or deletions in file A. A replacement batch is committed as one undoable edit, including variable-length replacements.
- Overwrite, insert, replace or delete bytes in file A. Undo and redo retain up to 128 edits and 8 MiB of patch data. Each edit is limited to 1 MiB. Export the entire modified file as a local download.
- Compare a second file at matching offsets, including unequal lengths. Navigate adjacent runs of differing bytes and inspect either file individually.
- Compare native code within the same instruction architecture by paired executable symbols, declared function body fingerprints or manually selected addresses, with address-aware instruction alignment, declared ELF/PE/Mach-O body bounds and a batch function comparison report.
- Align two binaries into insertion, deletion and replacement ranges, preview paired byte ranges, navigate each side independently, and apply selected changes from B to A using the existing undo and redo history.
- Generate and apply [BPS binary patches](https://github.com/Alcaro/Flips/blob/master/bps_spec.md) between files. The generator uses matching byte runs, a bounded source block index and repeated target bytes. The decoder supports all four standard BPS actions and verifies source, target and patch CRC32 checksums.
- Analyze either file using byte frequencies, Shannon entropy, clickable entropy blocks, printable ASCII and zero-byte ratios, and a SHA-256 fingerprint calculated locally using Web Crypto.
- Extract printable ASCII strings, including ASCII-range characters encoded as UTF-16LE or UTF-16BE at aligned or unaligned offsets. Filter by a case-sensitive substring, set the minimum character count, and navigate directly to the full matching byte range. Results are paginated in groups of 64 with bounded 160-character previews.
- Save named workspaces locally, restore files and edit history after a reload, and transfer complete snapshots in a portable workspace file.
- Add searchable, tagged bookmarks and annotations to file ranges or native function bodies. Persist them in the workspace.
- Inspect embedded DWARF compilation units, function names and ranges, source line mappings, and types with member offsets and type references.
- Discover probable function entries from frame prologues and validate bounded reachable bodies.
- Browse the retained edit journal and stage individual portable edits with byte-checked previews and undoable application.
- Keyboard navigation, dark/light themes, drag and drop, and a paged, virtualized hex view.

Structural inspection is intentionally bounded to the first 512 entries per table and does not perform executable loading or semantic validation. The by-offset comparison uses matching byte offsets. Insertions can shift subsequent differences. The entropy map uses at most 128 blocks, sized in multiples of 4 KiB, and uses the actual byte count for the final partial block. Entropy is measured in bits per byte, with a range of 0–8 for nonempty files. SHA-256 requires HTTPS or localhost. Open files are held in memory. Use the workspace library to keep an explicit local snapshot, or export the modified binary before closing the page.

## Persistent workspaces

Open **Workspaces** in the top toolbar. Enter a name and choose **Save new** to retain an independent snapshot in the browser's IndexedDB database. Open a saved workspace from the library, then choose **Update saved** to replace that snapshot with the current state (and change its name if needed). **Download** exports an existing saved snapshot, while **Export workspace** downloads the current state directly. **Import workspace** opens a portable `.blworkspace` file; choose **Save new** afterwards to keep it in the local library. Deleting a saved workspace removes its stored snapshot and leaves any currently open file buffers available.

A snapshot includes both current file contents and names, raw instruction architecture selections, the primary file's bounded undo/redo stacks (including batch edits), the selected byte range, hex page and scroll position, byte order, active inspector and subview, search input and symbol/string filter settings. It also retains the active native code address, analysis mode, index query and graph controls, selected WebAssembly function or paired native instruction comparison addresses, and up to 1,024 bookmarks with their annotations and tags. Earlier version-1 workspace snapshots without bookmark fields remain readable. Local disassembly and an active instruction comparison are recomputed from restored bytes. Executable reference indexes, fingerprint catalogs, batch function reports and other derived caches are built on demand in the restored session. Inactive panel results, search result pagination and unsubmitted edits are transient.

Saving is explicit. Update a workspace again after making further edits or moving to a new analysis position. A saved modified file retains its modified indicator and original edit history on restore. Workspace files use a versioned binary container with a bounded JSON manifest and exact binary payloads, with SHA-256 integrity checks for both file buffers and edit history. Restoring verifies sizes, revision chains and edit bounds before replacing the current buffers; replay checks the bytes being replaced. Existing snapshots are updated atomically, and stale saves from another tab are rejected.

The library supports up to 32 saved workspaces and 512 MiB of stored snapshots, subject to the browser's available quota. Each snapshot supports two 64 MiB files and the existing 128-edit/8 MiB history bound. The library stores only snapshot metadata in its listing and reads full bytes on demand. Workspace integrity checks require HTTPS or localhost. Saved data is local to the browser profile and site origin and is stored without application-level encryption. Clearing site data, private browsing or browser storage eviction can remove saved workspaces. Portable downloads allow recovery or transfer between browser profiles; binary downloads remain available separately.

## Bookmarks and the edit journal

Select a byte or range and choose **Bookmark** in the hex toolbar. The **Journal → Bookmarks** panel supports a title, tag and annotation, filtering by file or text, jumping to the range, editing its details and repositioning it using the current selection. Native declared bodies have a **Bookmark function** action. A validated heuristic body can be bookmarked from the function index. Current bookmark ranges are underlined in the hex view. Save or update a workspace to keep the notes and positions across reloads.

Bookmarks use fixed file offsets and retain the primary edit revision at placement. Changes to file A cause earlier bookmarks to be marked for verification; undoing back to the original revision restores their current status. Out-of-bounds bookmarks remain available for repositioning. Replacing a file clears its bookmarks after any required discard confirmation.

In **Journal → Patches**, the retained undo/redo history shows applied and undone edits, recorded offsets, counts and before/after byte previews. Export individual edits as `.blpatch` files or stage edits directly from the journal. **Import edit** reads a portable edit, checks its bounds, expected original bytes and resulting file size, and provides a preview. **Apply staged edit** applies a matching operation to file A as one undoable edit, including non-overlapping variable-length batch replacements. An insertion has no original bytes to verify and uses its recorded offset. File changes invalidate staged edits; the worker rechecks expected bytes before applying them. Portable edits use recorded offsets and byte preconditions, so whole-file identity is covered by the separate BPS format. The existing per-edit and history limits apply. Imported `.blpatch` files are bounded to 5 MiB. All processing remains local.

## Mach-O and universal binaries

Open a thin Mach-O image to inspect its header, load commands, segment and section ranges, declared library paths, symbol table and entry point. The Blood parser supports 32-bit and 64-bit headers in either byte order, with up to 512 load commands and 512 sections. Linked executables, dynamic libraries and bundles expose virtual address mappings. Little-endian 64-bit x86-64 and ARM64 images support native disassembly, references, control flow, call graphs and code comparison. Verified instruction sections delimit executable analysis when available. Named `LC_SYMTAB` entries identify file-backed symbols; `LC_FUNCTION_STARTS` supplies unnamed declared starts from bounded ULEB128 deltas. A start alone does not declare the function length. The dyld export trie (`LC_DYLD_EXPORTS_TRIE` or `LC_DYLD_INFO[_ONLY]`) also recovers names from stripped images. The symbol catalog shows regular, weak, thread-local, absolute, re-exported and stub/resolver entries, with the encoded terminal bytes and verified targets where available. Nlist and trie records retain their own file locations; native annotations deduplicate names. The trie is bounded to 16 MiB, 32,768 paths, 131,072 edges, 128 levels and 256-byte names. Invalid backing, cyclic paths and unsupported terminal flags are reported. See Apple's [Mach-O loader declarations](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h).

In **Structure → Symbols**, linked little-endian 64-bit x86-64 and ARM64 images expose import binding locations from regular, lazy and weak dyld opcode streams and from `LC_DYLD_CHAINED_FIXUPS`. The catalog identifies the dependency (including special lookup ordinals), name, encoded binding record, backed slot address, weak-import status and addend metadata. Chained imports support the three import-record encodings, uncompressed symbol pools, 64-bit absolute/offset pointer encodings, and ARM64e userland encodings with 16-bit or 24-bit binding ordinals. Authenticated pointer encodings are identified without performing authentication. Rebase records are traversed to reach later bind records. Chained import declarations are also available when their pointer format is unsupported or their locations cannot be verified. See Apple's [dyld chained-fixup declarations](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/fixup-chains.h).

The indirect symbol table (`LC_DYSYMTAB`) identifies file-backed imported pointer slots and instruction stubs from the associated section entries, when the nlist table remains available. Each metadata source retains its own encoded record location. Native references deduplicate names, annotate slots and executable stub destinations as `library!symbol`, and allow navigation from Symbols, the executable index and call graph. A slot identifies the import binding location, while a stub identifies a mapped code target; the runtime callee remains unresolved. Streams and chained metadata are limited to 16 MiB per declaration, 32,768 bindings per stream or catalog, at most 131,072 opcode/pointer traversal steps per scan, 16,384 chain pages and 256-byte names. Invalid opcode streams or chain pages are omitted with diagnostics. Threaded opcode bindings, compressed chained symbol pools, 32-bit and kernel/cache pointer formats are outside the current import parser.

Universal (fat32/fat64) architecture tables are inspected independently of thin images. Each slice must be in bounds, aligned, non-overlapping, and agree with the inner CPU type and subtype. In **Structure → Headers**, select a slice's exact bytes, download the slice, or choose **Open [architecture] slice as B** to inspect it in the normal file-B workflows. The outer file A remains available. The catalog is limited to 64 architectures. Fat container and inner slice offsets are displayed in their respective opened files. The parser inspects on-disk declarations without loading images, applying fixups, interpreting code signatures or evaluating compact unwind operations. Mach-O entry mapping currently uses `LC_MAIN`.

## DWARF debug information

Open **Structure → Debug info** for embedded DWARF in ELF, Mach-O or PE/COFF. Choose Functions, Source lines or Types and filter names, source files, exact linked addresses or type identifiers. Functions display their declared ranges, names, linkage names and source declarations where available. Line rows show their source location and address interval; verified backed code ranges can be selected in the hex view and opened in the native decoder when its architecture is supported. Types display their declared kind, size, referenced type and direct structure/class/union members with constant offsets. Click a type reference to find its DIE in the catalog.

The native parser uses [gimli 0.32.3](https://docs.rs/gimli/0.32.3/gimli/) and [object 0.39.1](https://docs.rs/object/0.39.1/object/). It reads embedded uncompressed DWARF sections, standard ELF Zlib and Zstandard compressed sections, and legacy GNU `.zdebug_*` Zlib sections. Decompression uses [flate2 1.1.11](https://docs.rs/flate2/1.1.11/flate2/) and [ruzstd 0.9.1](https://docs.rs/ruzstd/0.9.1/ruzstd/); streams must match their declared size and termination, Zstandard windows are bounded to 32 MiB, and checksums are verified when present. The parser retains up to 512 units, 131,072 DIEs, 4,096 functions, 4,096 types, 8,192 members and 16,384 line rows. Total loaded debug section data after decompression is bounded to 32 MiB and the JSON catalog to 16 MiB. Unsupported compression, split/external debug information, location expressions, relocated addresses in object files and incomplete declarations are reported or omitted. File addresses are resolved only through backed linked-image mappings. Source paths and line numbers are read from metadata; source files are never fetched. The catalog is generated on demand and invalidated by edits or file replacement.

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

## Native x86-64 and ARM64 code inspection

Open **Structure → Native code**. Executable ranges and the preferred entry point come from the Blood address mapper for ELF64 (little endian, EM_X86_64 or EM_AARCH64), PE32+ (AMD64 or ARM64), and linked little-endian 64-bit Mach-O (x86-64 or ARM64). Open a verified universal slice before decoding its instructions. Choose a virtual address, use the selected byte, or open a mapped executable range. For raw files, choose x86-64 (the default) or ARM64 independently for each loaded file, using file offsets and address zero as the assumed load base. ARM64 instructions occupy four bytes and must start at a four-byte-aligned virtual address. Selecting a byte within a complete instruction word uses the start of that word. Big-endian AArch64, AArch32 and hybrid ARM64EC/ARM64X images are outside native decoding support. From **Structure → Symbols**, use **Disassemble** for a symbol whose declared virtual address and file bytes agree with an executable mapping. Both loaded files are supported; edits refresh the current decoding window where its virtual address remains valid, and file replacement refreshes the decoded view. Navigating to a decoded address selects its first instruction in the hex editor.

- **Instructions** displays Intel-syntax x86-64 or AArch64 assembly, exact encoded bytes and link-time/preferred virtual addresses. Select an instruction to highlight its bytes. Follow direct call/jump targets to mapped executable bytes, or select statically resolved memory references. Exact-address symbol names are annotated, including PE import address table slot names and ELF GOT slot names from `R_X86_64_GLOB_DAT`, `R_X86_64_JUMP_SLOT`, `R_AARCH64_GLOB_DAT` and `R_AARCH64_JUMP_SLOT` relocations. Linkage slots are not interpreted as resolved function addresses. The bounded symbol index is refreshed after edits.
- **References** groups direct branch/call, RIP/EIP-relative or absolute memory references, and AArch64 PC-relative address, page and literal-load references by target, with navigation to their source instructions. A memory or address reference may expose a clickable, inferred NUL-terminated UTF-8 or UTF-16LE string preview of up to 96 backed bytes. For ARM64, adjacent ADRP+ADD and ADRP+load/store sequences can infer full addresses, and adjacent load/branch sequences (including the usual ELF PLT sequence) can infer linkage slots. These references are labeled inferred. The analysis does not track arbitrary register values or resolve runtime indirect callees; reachable analysis rejects inferred sequences that cross known entry or control-flow targets. Runtime x86 FS/GS bases remain unresolved.
- **Control flow** shows basic blocks and direct edges in the current analysis, including conditional fallthrough and call return sites. Select a graph block or its list entry to highlight the corresponding bytes. Exits, indirect edges and return/exception terminators are identified in the block list.

Verified nonzero ELF FUNC/IFUNC symbol sizes, ELF unwind FDE ranges, AMD64 and ARM64 PE exception-directory runtime function ranges, and Mach-O compact-unwind intervals provide declared body extents. **Declared function body** limits reachable traversal to a verified extent starting at the selected address (still subject to the 512-instruction and 64 KiB limits). PE runtime records, ELF unwind FDEs and Mach-O compact-unwind intervals also appear in the executable index when no symbol name exists. Up to 16,384 complete PE records are scanned. ARM64 exception entries use eight-byte `.pdata` records. Packed unwind entries and fragments encode their length in instruction words, while full records use the length in the backed `.xdata` header. Jump-island links have no declared length and are skipped. See [ARM64 exception handling](https://learn.microsoft.com/en-us/cpp/build/arm64-exception-handling?view=msvc-170). Ambiguous, non-executable or incompletely backed ranges are omitted. Unwind operations are not interpreted. Conflicting sizes from declarations of the same kind at one address are omitted. Verified ELF symbol sizes take precedence over disagreeing unwind ranges, which can describe contiguous parts of a larger function. Follow a target to select its own declared body when available, or reachable analysis otherwise.

For ELF64 little-endian executables and shared objects, `.eh_frame` CIE/FDE records supply body extents even after symbol stripping. If the named section is unavailable, the parser uses the `PT_GNU_EH_FRAME` segment and its `.eh_frame_hdr` search table, corroborating each entry against a sequentially parsed FDE record and matching initial address. A sectionless header without a table must lead to a verified zero-terminated frame sequence. This follows the [AMD64 ABI frame format](https://refspecs.linuxfoundation.org/elf/x86_64-abi-0.99.pdf) and [LSB exception frame format](https://refspecs.linuxfoundation.org/LSB_5.0.0/LSB-Core-generic/LSB-Core-generic.pdf). Supported representations include absolute and PC-relative fixed-width or LEB128 pointers, aligned absolute pointers and header-relative search table fields. Indirect FDE pointers and unsupported base applications are skipped. CIE augmentation metadata is parsed to locate the FDE encoding; CFI instructions, personalities and LSDA contents are not evaluated. Metadata and code must resolve through unique, fully file-backed virtual intervals, and code ranges must be executable. Scans are bounded to 16 MiB, 32,768 records and 16,384 FDEs. An FDE describes an unwind-covered code interval, which can be a whole function, a fragment or a trampoline range. Unnamed FDE extents participate in the function index, declared-body disassembly and fingerprint catalog.

For linked little-endian 64-bit x86-64 and ARM64 Mach-O images, version-1 `__TEXT,__unwind_info` regular and compressed second-level pages provide verified executable intervals. A compact-unwind row may cover adjacent functions with the same encoding. The native index splits these intervals at corroborating `LC_FUNCTION_STARTS` addresses and skips the initial part of a range marked as a fragment. Extents participate in declared-body analysis, function indexing and fingerprint comparisons. The parser validates page and index bounds, encoding references and unique executable section backing, and limits scans to 16 MiB, 4,096 pages and 16,384 entries. It does not evaluate unwind operations or LSDA contents. See [LLVM compact unwind encodings](https://github.com/llvm/llvm-project/blob/main/libunwind/include/mach-o/compact_unwind_encoding.h).

Choose **Linear sweep** to decode up to 256 instructions and 4,096 input bytes per window, stopping at an invalid, unsupported or truncated instruction, the end of unambiguous executable backing, or the instruction limit. Next window and Back navigate between results. Linear sweep may interpret embedded data as code.

Choose **Reachable paths** to explore direct conditional and unconditional branches and fallthrough from the selected entry, including backward branches. The traversal stops each path at a return, halt, unresolved indirect jump, overlap, invalid or unsupported instruction or unmapped boundary. It follows call return sites and shows call edges; choose a call target to explore its callee. Each analysis is bounded to 512 instructions in a contiguous unambiguous executable window of up to 64 KiB, with up to 32 KiB before the entry. It reports when a transfer leaves this range or the work limit is reached.

**Export analysis** downloads assembly listings with address and byte annotations, the JSON report or a Graphviz DOT graph including external/unresolved edges. The analysis and file bytes stay local. Symbol annotations scan at most 131,072 entries and index the first 2,048 named, file-backed symbols, with up to four aliases per address. The same relocation limits apply to an additional 2,048 named ELF linkage slots. Mach-O pointer slots and executable import stubs share the native symbol annotation limit. The Symbols panel retains its existing paged catalog. The Instructions, References and Control flow views describe the current analysis. Undeclared function boundaries, resolved runtime indirect targets, dynamic loading, applied relocations and ASLR are outside the analysis. ARM64 instructions and extensions that the decoder does not implement stop local decoding with an explicit unsupported-instruction status. Raw padding and zero-filled virtual memory are excluded, and addresses remain exact 64-bit values across the WebAssembly boundary.

### Executable-wide reference and function index

Open **Index** in Native code and choose **Build index**, or select **Find incoming references** at the decoded start or **Xrefs** beside an instruction reference. The Symbols panel also offers **Find references** for symbols with a verified file-backed address, including data and linkage slots. The worker scans unambiguous file-backed executable mappings in bounded batches. It restarts decoding at verified executable ELF section starts, the entry point and cataloged code symbols. Invalid encodings advance by one byte on x86-64. Invalid or unsupported ARM64 words advance by four bytes; unaligned span boundaries and incomplete words are excluded and reported separately. An ARM64 scan retains up to three prior words across batch boundaries for adjacent inferred address sequences. The scan is a linear sweep, so embedded data, overlapping instruction streams and uncertain boundaries can cause false positives or missed references.

- **File references** searches all indexed instruction targets by exact hexadecimal/decimal address or case-insensitive symbol substring. Filter direct calls, branches, static memory operands, address formation, page addresses, indirect call/jump memory slots and unresolved indirect calls. Each result navigates to its source instruction or to a mapped target. Indirect slots are never treated as resolved callees.
- **Functions** lists mapped entry points, code symbols, declared Mach-O starts, executable direct-call targets and recognized x86-64/ARM64 frame-prologue sequences as function candidates, with their evidence and indexed direct-call counts. Open a candidate or use **Find callers** to see its incoming direct calls. Symbols and candidates do not prove function boundaries.
- Pause or leave the view to stop after the current batch, and resume the same file's partial index. Coverage, invalid-byte counts and limits remain visible. Editing or replacing a file or changing its raw architecture invalidates its cached analysis. No executable code is executed and the index stays in the browser.

The scan covers at most 64 MiB of mapped bytes (including aliases), retaining up to 1,048,576 compact reference records and 16,384 function candidates per loaded file. Ambiguous virtual mappings and zero-filled/padding ranges are excluded. The scan reports a partial result if a byte or reference limit is reached, and the candidate cap is reported separately. Pagination and exact-address queries work on the available coverage.

### Heuristic function discovery

The executable sweep also recognizes canonical x86-64 frame-pointer prologues (including ENDBR64-prefixed forms) and ARM64 paired frame-register stores and setup, including common stack-allocation and pointer-authentication prefixes. These are labeled as heuristic evidence and can find uncalled, stripped routine entries. After building the index, choose **Validate candidate** for an entry without a declared extent. The reachable decoder explores at most 64 KiB and 512 instructions, bounded by the next known candidate and executable interval. A contiguous, warning-free traversal with a return and no unresolved indirect exit is labeled as an inferred return-bounded body; other traversals remain incomplete. The inference can be bookmarked or opened as code. Inferred body sizes do not become verified declarations for fingerprint matching or call ownership. Optimized leaf functions without these signatures can remain undiscovered, and embedded data can resemble instructions.

### Executable call graph

Open **Native code → Index → Call graph** and build the executable index. Choose a root by hexadecimal/decimal address or indexed symbol, or use **Open call graph** from a function candidate. The graph groups indexed direct calls, indirect call slots and unresolved indirect calls by source and target. A call site is assigned to a caller only if its full instruction fits within a unique verified declared body; uncovered or overlapping sites remain individual unattributed callers. Direct-call target candidates can be explored even when they have no declared body. Indirect memory slots expose their backed address and name where available, including labeled inferred ARM64 slot references; unresolved register or dynamic-memory calls retain their call site without a resolved callee.

Choose callers, callees or both and a depth of one to three. Click a function node to focus its neighborhood, open the selected root's code, inspect call sites, or select indirect slot bytes. Recursion remains visible as self-edges or cycles. The graph is drawn from the bounded linear executable index, so findings are static and coverage-dependent. The report retains up to 32,768 grouped edges per file, with four call-site previews per group, and each displayed/exported neighborhood is limited to 64 nodes and 128 edges. Use the existing indexed reference search from an edge to inspect additional calls. The interface and JSON/DOT exports identify partial coverage and reached limits. File edits invalidate the cached graph together with its executable index.

### Native code comparison

Open both files and select **Compare → Code diff**. Both files must use the same instruction architecture; raw architecture selectors are also available here. Enter each file's virtual address (or raw offset), use a selected executable byte, or choose the entry points. **Pair functions by symbol name** searches the indexed executable names in both files. A pair is automatic only when the exact name maps to a unique address in both indexes. Names appearing on only one side or at multiple addresses are listed separately, with manual address selection. This is a match of indexed names, not an assertion that the underlying functions are identical or that unindexed names are absent.

The default analysis uses each side's declared body if verified and reachable paths otherwise. You can also choose unrestricted reachable paths or linear sweep within their existing window limits. The comparator aligns at most 512 decoded instructions per side by their encodings, using only decoder-identified static address fields as alignment wildcards. ARM64 masks address bit fields within each instruction word, preserving the remaining opcode, register and immediate bits. It distinguishes:

- Same encoded bytes and reference addresses.
- Address adjustments where other instruction bytes match and the reference is the same address, an aligned instruction target, or a uniquely matching indexed symbol.
- Changed or unmatched static references, modified encodings, and rows present on only one side.

Select either side's instruction to highlight its actual bytes, filter changes or address adjustments, page through rows and download the complete bounded comparison as JSON or text. Edits invalidate and refresh the comparison. The alignment is heuristic; address adjustments do not establish equivalent behavior or identical referenced contents. Ordinary immediates and register-relative displacement bytes are preserved. For byte-exact changes and applying patches, use the existing offset/aligned byte comparison.

#### Function body fingerprint catalog

In **Code diff → Pair functions by body fingerprint**, choose **Build catalog** to scan verified declared ELF and PE bodies in both files, including unnamed AMD64 and ARM64 PE runtime functions. Pause or leave the panel between bounded batches and resume the cached scan later. Edit, undo, redo or file replacement invalidates the catalog.

Each body has a SHA-256 digest of its complete bytes, including padding. **Address-normalized body** additionally masks decoder-identified static address fields in reachable instructions while retaining the rest of the body unchanged. The normalized digest includes field locations (and partial-bit masks for ARM64), reference kinds and relative offsets for targets inside the body; external target identities are ignored. Bodies with incomplete, invalid or overlapping reachable decoding have only an exact digest. Matching exact or normalized hashes do not establish behavioral equivalence, and this feature does not discover undeclared function boundaries.

Filter groups by unique match, ambiguous match or presence on one side, and search by indexed name, virtual address or fingerprint. Unique groups open directly in the instruction comparison. Repeated fingerprints are ambiguous when both files have matching bodies and either side has multiple candidates. Use the displayed addresses to select manually, or export all groups for the selected method (including all group members, coverage and warnings) as JSON. Uniqueness and absence are scoped to the processed catalog, including when paused.

Per file the catalog processes up to 16,384 verified declared bodies, at most 64 KiB per body and 64 MiB total body bytes. The reachable decoder retains its 512-instruction limit. Skipped bodies, normalization availability and catalog coverage are reported. This operation uses the browser's Web Crypto SHA-256 and requires HTTPS or localhost. All bytes and fingerprints stay local unless the user downloads the report.

#### Batch function comparison

Open **Code diff → Batch function diff** and choose **Build report**. The report reuses the per-file fingerprint catalogs, then covers the union of indexed executable function names and verified declared bodies. Pause or leave the panel between bounded scan/matching batches and resume later. Editing, undo, redo or replacing either file invalidates the report and its catalog state.

The matcher first associates mutually consistent unique shared names, followed by fingerprints unique in the full indexed catalogs (exact body bytes, then address-normalized body). Contradictory unique-name links remain ambiguous. A unique symbol pair retains its identity when another unique fingerprint points elsewhere; alternative content evidence is displayed for review. Remaining shared name/hash groups are kept as ambiguous connected groups so duplicate members are represented once. Bodies with unavailable hashes remain visible as unverified when paired by name.

For candidates with no stronger shared evidence, the matcher estimates similarity using the Dice coefficient of sorted hashes of adjacent normalized instruction encodings. Ordinary immediates remain in the encoding tokens. It samples up to 12 distinct anchors per body, ignores common postings with more than 32 members, requires at least two sampled anchors, six decoded instructions and a 65% instruction-count ratio, and scores up to 64 candidates per function. A heuristic automatic pair requires a mutual best score of at least 72% and an eight-percentage-point margin over each runner-up. Strong evaluated alternatives that cannot be confidently assigned remain ambiguous. Candidate searches exceeding the per-function limit withhold affected automatic matches; if the 131,072-score budget is reached, automatic similarity matching is withheld for the report. At most 2,097,152 compact feature words are retained per file; missing feature data does not affect exact/normalized matching. The score is a structural estimate over decoded reachable instruction pairs, not a semantic comparison.

The report distinguishes identical body bytes, address-normalized matches, changed bodies, unverified body pairs, ambiguous groups and unmatched functions in each catalog. Matched pairs with different virtual addresses are also flagged and can be filtered independently, including identical bodies at moved addresses. Filter by result or matching method, search names or addresses and open any selected pair in Code diff. Ambiguous groups expose address and scored-candidate selection without forcing a pairing. Unmatched status is scoped to the processed catalog and sampled matching evidence; missing or changed/renamed functions may remain unmatched. Export the entire report (all groups, conflicts, scored suggestions, counts and coverage) as JSON or its tabular summary as CSV. Export serialization runs in the worker and stays local.

The native decoder uses [iced-x86 1.22.0](https://github.com/icedland/iced/tree/v1.22.0) (MIT) for x86-64 and [yaxpeax-arm 0.5.0](https://docs.rs/yaxpeax-arm/0.5.0/yaxpeax_arm/) (0BSD) with yaxpeax-arch 0.3.4 (0BSD) for ARM64, pinned with their dependencies in `native/Cargo.lock`. The additional module is loaded only when decoding native instructions. Its [third-party notices](native/THIRD_PARTY_LICENSES.txt) are also included in the static build as `native-licenses.txt`.

## Native reference index benchmark

Run `npm run build` followed by `npm run benchmark:native`. The benchmark generates a deterministic 4 MiB x86-64 buffer containing 262,144 repeated instruction blocks, with one shared call target and 256 distributed memory targets. It builds the executable index and measures nine sequential queries per workload after three warmup queries. The input, results and reference totals remain the same before and after the optimization.

Measured on 2026-12-29 using Node.js 24.16.0 and an Intel Xeon E5-2680 v4 VPS, with one benchmark process. The baseline uses the previous reference sweep; the two final runs include the new function-discovery scanner. Times are milliseconds.

| Workload | Previous median (min–max) | Final median, run 1 (min–max) | Final median, run 2 (min–max) |
| --- | ---: | ---: | ---: |
| Unfiltered reference pages | 9.706 (6.862–15.945) | 0.278 (0.188–0.423) | 0.333 (0.294–0.843) |
| Shared direct-call target pages | 17.144 (15.996–26.109) | 0.288 (0.218–0.484) | 0.138 (0.119–0.291) |
| Distinct memory-target queries | 31.919 (26.699–45.055) | 0.461 (0.438–0.556) | 0.341 (0.236–0.435) |

All runs retained 524,288 references. The aggregate query totals were 4,718,592, 2,359,296 and 9,216 respectively. Index construction took 430.09 ms in the baseline and 263.11/256.39 ms in the final runs; the shared host exhibited additional build-time variability during concurrent checks. The first exact-target query in each final run took 155.78/158.04 ms to construct compact target postings. Unfiltered pages use chunk counts directly. The lazy exact-target index retains at most 65,536 distinct targets, compact 32-bit postings of at most 4 MiB and a single filtered posting list of at most 4 MiB. High-cardinality or multi-target queries retain the bounded sweep, and partial index queries remain coverage-aware. These figures characterize this reproducible workload and warmed queries; they do not represent every binary or a production load test.

## Build locally

Requires [Blood 0.0.23](https://github.com/anomalyco/blood/releases/tag/v0.0.23), wasm-ld (tested with LLVM 21), Bash, Rust/Cargo with the `wasm32-unknown-unknown` target (tested with Rust 1.97.1), and Node.js 24 for tests. The Blood compiler is pre-alpha, so the exact version is pinned.

Install the official Blood release into `.toolchain/blood/` (or put `blood` on PATH). The Linux x86_64 archive SHA-256 is `22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a`. Verify the archive before extraction. On Ubuntu, LLVM's `lld-21` package can be installed using the system package manager, or downloaded with `apt download lld-21` and extracted into `.toolchain/lld/` using `dpkg-deb -x` to avoid changing system packages.

```sh
rustup target add wasm32-unknown-unknown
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
- `engine/macho.blood` — Mach-O headers, load commands, segments, sections, symbols, universal slices and function starts.
- `engine/macho_exports.blood`, `engine/macho_unwind.blood` — bounded dyld export-trie decoding and compact-unwind code intervals.
- `engine/macho_bindings.blood`, `engine/macho_chains.blood`, `engine/macho_indirect.blood` — dyld opcode bindings, chained import metadata and indirect symbol slots and stubs.
- `engine/analysis.blood` — bounded byte histograms and string extraction.
- `engine/patches.blood` — checked BPS delta encoding, decoding and CRC32 verification.
- `engine/matching.blood` — bounded shared block matching for BPS and aligned comparisons.
- `engine/alignment.blood` — exact small-gap comparison and bounded anchor matching.
- `engine/search.blood` — linear exact and masked scans, match paging and bounded batch byte replacement.
- `engine/symbols.blood` — bounded symbol pagination and filtering.
- `engine/elf_symbols.blood`, `engine/pe_symbols.blood`, `engine/wasm_symbols.blood` — format-specific linkage and file-backed address resolution.
- `engine/elf_dynamic.blood`, `engine/dynamic_report.blood`, `engine/dynamic_symbols.blood`, `engine/dynamic_relocations.blood` — ELF dynamic tag parsing and sectionless linker metadata.
- `engine/pe_runtime_functions.blood` — AMD64 and ARM64 exception-directory runtime function declarations.
- `engine/elf_unwind.blood` — bounded ELF frame/header decoding and verified FDE code intervals.
- `engine/pe_resources.blood`, `engine/resource_details.blood` — bounded resource tree traversal and string/version decoding.
- `engine/addresses.blood` — checked ELF and PE image ranges and bidirectional address resolution.
- `engine/relocations.blood`, `engine/elf_relocations.blood`, `engine/pe_relocations.blood`, `engine/relocation_types.blood` — bounded relocation inspection and architecture-specific identifiers.
- `engine/wasm_functions.blood`, `engine/wasm_code.blood`, `engine/wasm_opcodes.blood` — bounded function catalog, instruction decoding and opcode assignments.
- `native/src/lib.rs` — x86-64 decoding, shared bounded linear and reachable decoding, basic blocks and control-flow edges.
- `native/src/debug_info.rs` — bounded DWARF section decompression, catalogs, types, addresses and source-line metadata.
- `native/src/arm64.rs` — AArch64 instruction decoding, typed control flow and static or inferred address references.
- `web/native-engine.js` — native WebAssembly ABI adapter and navigation using Blood address maps.
- `web/native-code.js` — native code, reference and interactive control-flow views.
- `web/native-export.js` — assembly, report JSON and Graphviz DOT exports.
- `web/native-index.js` — compact executable-wide reference records, bounded scan progress and function candidates.
- `web/native-index-view.js` — index controls, target queries, pagination and code navigation.
- `web/native-call-graph.js`, `web/native-call-graph-view.js` — bounded caller/callee neighborhoods, interactive graph and exports.
- `web/debug-info.js`, `web/debug-view.js` — paginated DWARF queries, type links and exact mapped-byte navigation.
- `web/journal-view.js`, `web/patch-journal.js` — workspace annotations and portable byte-checked edit preview/application.
- `web/workspace-format.js` — versioned portable workspace encoding, integrity and history validation.
- `web/workspace-store.js` — transactional IndexedDB snapshot library and storage limits.
- `web/workspace-view.js` — local workspace management, download/import and restoration controls.
- `web/native-address-fields.js` — shared per-byte masks for address normalization.
- `web/native-compare.js` — unique symbol pairing, bounded address-aware instruction alignment and text comparison export.
- `web/native-compare-view.js` — paired file controls, result filters and byte navigation.
- `web/native-fingerprints.js`, `web/native-fingerprint-view.js` — bounded body hashing, compact instruction features, explicit duplicate groups, progress, search and catalog export.
- `web/native-batch-diff.js`, `web/native-batch-view.js` — bounded multi-stage function matching, similarity estimates, report navigation and exports.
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

There is no application server, database, upload endpoint, telemetry, or external runtime dependency. Both WebAssembly modules have no host imports. The build outputs static files in `dist/`.

## Deployment

The production configuration at `deploy/nginx/binary.micutu.com.conf` serves the static build behind the existing Cloudflare Tunnel using a dedicated origin certificate. The wildcard tunnel routes HTTPS to local Nginx and the ACME challenge to the existing HTTP webroot. The application does not require a separate service or listening port.

Publish a verified build under `/var/www/binarylab/releases/<revision>/` and atomically update `/var/www/binarylab/current` to that directory. Nginx serves the current symlink and sets a restrictive Content Security Policy and `Cache-Control: public, no-cache, no-transform` to prevent edge script injection. Verify `nginx -t` before activating configuration changes. Roll back by pointing the symlink at the previous verified release.

```sh
BINARYLAB_TEST_URL=https://binary.micutu.com npm run test:browser
```
