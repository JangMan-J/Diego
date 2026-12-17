import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.FunctionRenameOption;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.decompiler.parallel.DecompileConfigurer;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.util.cparser.C.CParser;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.task.TaskMonitor;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Headless Ghidra script embedded in diego:
 * - Imports optional Go RTTI C structs via CParser.
 * - Defines fixed-length non-NUL-terminated Go/Rust string literals in read-only data.
 * - Seeds bounded [start, end) disassembled functions, 1-byte callee stubs, and labels/itabs
 *   with DisassembleCommand.enableCodeAnalysis(false).
 * - Decompiles target functions in parallel via ParallelDecompiler.
 */
public class DiegoHeadless extends HeadlessScript {

    private record FuncSpec(
        long startVa,
        long endVa,
        String rawName,
        String sourceLoc,
        String abi,
        boolean noReturn
    ) {}

    private static final int SAFE_SYMBOL_LEN = 1960;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("DiegoHeadless expects 1 JSON spec path");
        }
        Path specPath = Path.of(args[0]);
        JsonObject spec = JsonParser.parseString(
            Files.readString(specPath, StandardCharsets.UTF_8)
        ).getAsJsonObject();

        long minLoadVaddr = parseHexLong(getStringOr(spec, "min_load_vaddr", "0x0"));
        long imageBase = currentProgram.getImageBase().getOffset();
        long addrDelta = imageBase - minLoadVaddr;
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        String labelsTsv = getStringOr(spec, "labels_tsv", "");
        String stubsTsv = getStringOr(spec, "stubs_tsv", "");
        String functionsTsv = getStringOr(spec, "functions_tsv", "");
        String stringsTsv = getStringOr(spec, "strings_tsv", "");
        String stringHeadersTsv = getStringOr(spec, "string_headers_tsv", "");
        String refsTsv = getStringOr(spec, "refs_tsv", "");
        String prototypesTsv = getStringOr(spec, "prototypes_tsv", "");
        String structsHeader = getStringOr(spec, "structs_c_path", "");
        boolean preferAbiInternal = !spec.has("use_abi_internal") || spec.get("use_abi_internal").getAsBoolean();
        int decompileTimeout = spec.has("decompile_timeout_sec")
            ? spec.get("decompile_timeout_sec").getAsInt()
            : 60;
        String outputJson = getStringOr(spec, "output_json", "");
        boolean readOnlyDecompile = spec.has("read_only") && spec.get("read_only").getAsBoolean();

        FunctionManager fm = currentProgram.getFunctionManager();
        SymbolTable st = currentProgram.getSymbolTable();
        Listing listing = currentProgram.getListing();
        Namespace globalNs = currentProgram.getGlobalNamespace();
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        boolean hasAbiInternal = preferAbiInternal && (fm.getCallingConvention("abi-internal") != null);

        int labelsApplied = 0;
        int stubsCreated = 0;
        int functionsDisassembled = 0;
        int functionsCreated = 0;
        int stringsDefined = 0;
        int stringHeadersDefined = 0;
        int refsApplied = 0;
        int noreturnApplied = 0;
        int prototypesApplied = 0;
        boolean structsImported = false;

        if (!readOnlyDecompile && (
            !labelsTsv.isEmpty() || !stubsTsv.isEmpty() || !functionsTsv.isEmpty()
            || !stringsTsv.isEmpty() || !stringHeadersTsv.isEmpty()
            || !refsTsv.isEmpty() || !prototypesTsv.isEmpty() || !structsHeader.isEmpty()
        )) {
            int tx = currentProgram.startTransaction("diego seed");
            boolean commit = false;
            try {
                // 1. Optional C structs import from Go RTTI
                if (!structsHeader.isEmpty()) {
                    Path hp = Path.of(structsHeader);
                    if (Files.isRegularFile(hp)) {
                        byte[] hdrBytes = Files.readAllBytes(hp);
                        if (hdrBytes.length > 0) {
                            try {
                                CParser parser = new CParser(dtm, true, null);
                                parser.parse(new ByteArrayInputStream(hdrBytes));
                                structsImported = true;
                            } catch (Exception e) {
                                println("diego note: CParser skipped partial structs: " + e.getMessage());
                            }
                        }
                    }
                }

                // 2. Define fixed-length UTF-8 strings at exact (va, len)
                if (!stringsTsv.isEmpty()) {
                    try (BufferedReader br = Files.newBufferedReader(Path.of(stringsTsv), StandardCharsets.UTF_8)) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (line.isEmpty()) continue;
                            monitor.checkCancelled();
                            int tab = line.indexOf('\t');
                            if (tab < 0) continue;
                            long va = parseHexLong(line.substring(0, tab));
                            int slen = Integer.parseInt(line.substring(tab + 1).trim());
                            if (slen <= 0 || slen > 16384) continue;
                            Address sAddr = space.getAddress(va + addrDelta);
                            Address eAddr = space.getAddress(va + slen - 1 + addrDelta);
                            if (!currentProgram.getMemory().contains(sAddr) || !currentProgram.getMemory().contains(eAddr)) {
                                continue;
                            }
                            if (listing.getDefinedDataAt(sAddr) != null) continue;
                            try {
                                listing.clearCodeUnits(sAddr, eAddr, false);
                                listing.createData(sAddr, StringDataType.dataType, slen);
                                stringsDefined++;
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }

                // 2b. Define 16-byte GoString (ptr, len) headers in data sections
                if (!stringHeadersTsv.isEmpty()) {
                    DataType goStringDt = ensureGoStringDataType(dtm);
                    try (BufferedReader br = Files.newBufferedReader(Path.of(stringHeadersTsv), StandardCharsets.UTF_8)) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            String trimmed = line.trim();
                            if (trimmed.isEmpty()) continue;
                            monitor.checkCancelled();
                            long va = parseHexLong(trimmed);
                            Address hAddr = space.getAddress(va + addrDelta);
                            Address eAddr = space.getAddress(va + 15 + addrDelta);
                            if (!currentProgram.getMemory().contains(hAddr) || !currentProgram.getMemory().contains(eAddr)) {
                                continue;
                            }
                            try {
                                listing.clearCodeUnits(hAddr, eAddr, false);
                                listing.createData(hAddr, goStringDt);
                                stringHeadersDefined++;
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }

                // 3. Disassemble & create bounded target functions
                List<FuncSpec> funcSpecs = new ArrayList<>();
                if (!functionsTsv.isEmpty()) {
                    try (BufferedReader br = Files.newBufferedReader(Path.of(functionsTsv), StandardCharsets.UTF_8)) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (line.isEmpty()) continue;
                            String[] parts = line.split("\t", 6);
                            if (parts.length < 3) continue;
                            long sVa = parseHexLong(parts[0]);
                            long eVa = parseHexLong(parts[1]);
                            if (Long.compareUnsigned(eVa, sVa) <= 0) eVa = sVa + 1;
                            String rName = parts[2];
                            String sLoc = parts.length >= 4 ? parts[3] : "";
                            String abi = parts.length >= 5 ? parts[4].trim() : "";
                            boolean noRet = parts.length >= 6 && "1".equals(parts[5].trim());
                            funcSpecs.add(new FuncSpec(sVa, eVa, rName, sLoc, abi, noRet));
                        }
                    }
                }

                funcSpecs.sort(Comparator.comparingLong(FuncSpec::startVa).reversed());

                AddressSet startSet = new AddressSet();
                AddressSet restrictedSet = new AddressSet();
                for (FuncSpec fs : funcSpecs) {
                    monitor.checkCancelled();
                    Address sAddr = space.getAddress(fs.startVa() + addrDelta);
                    Address eAddr = space.getAddress(fs.endVa() - 1 + addrDelta);
                    if (!currentProgram.getMemory().contains(sAddr)) continue;
                    if (!currentProgram.getMemory().contains(eAddr)) eAddr = sAddr;

                    Function existing = fm.getFunctionAt(sAddr);
                    if (existing != null && existing.getBody().getNumAddresses() <= 1 && (fs.endVa() - fs.startVa()) > 1) {
                        fm.removeFunction(sAddr);
                    }
                    if (listing.getInstructionAt(sAddr) == null) {
                        startSet.add(sAddr);
                        restrictedSet.add(new AddressRangeImpl(sAddr, eAddr));
                        functionsDisassembled++;
                    }
                }

                if (!startSet.isEmpty()) {
                    DisassembleCommand cmd = new DisassembleCommand(startSet, restrictedSet, true);
                    cmd.enableCodeAnalysis(false);
                    cmd.applyTo(currentProgram, monitor);
                }

                for (FuncSpec fs : funcSpecs) {
                    monitor.checkCancelled();
                    Address sAddr = space.getAddress(fs.startVa() + addrDelta);
                    Address eAddr = space.getAddress(fs.endVa() - 1 + addrDelta);
                    if (!currentProgram.getMemory().contains(sAddr)) continue;
                    if (!currentProgram.getMemory().contains(eAddr)) eAddr = sAddr;

                    AddressRangeImpl fullRange = new AddressRangeImpl(sAddr, eAddr);
                    AddressSet body = new AddressSet();
                    InstructionIterator it = listing.getInstructions(new AddressSet(fullRange), true);
                    while (it.hasNext()) {
                        Instruction insn = it.next();
                        if (insn.getMaxAddress().compareTo(eAddr) <= 0) {
                            body.add(new AddressRangeImpl(insn.getMinAddress(), insn.getMaxAddress()));
                        }
                    }
                    if (body.isEmpty() || !body.contains(sAddr)) {
                        body.add(sAddr);
                    }

                    List<Address> toRemove = new ArrayList<>();
                    Iterator<Function> overlapIt = fm.getFunctionsOverlapping(body);
                    while (overlapIt.hasNext()) {
                        Function ov = overlapIt.next();
                        if (!ov.getEntryPoint().equals(sAddr)) {
                            toRemove.add(ov.getEntryPoint());
                        }
                    }
                    for (Address rem : toRemove) {
                        fm.removeFunction(rem);
                    }

                    String cleanName = sanitizeSymbolName(fs.rawName());
                    Function fn = fm.getFunctionAt(sAddr);
                    if (fn == null) {
                        fn = fm.createFunction(cleanName, globalNs, sAddr, body, SourceType.USER_DEFINED);
                        functionsCreated++;
                    } else {
                        if (!cleanName.equals(fn.getName())) {
                            fn.setName(cleanName, SourceType.USER_DEFINED);
                        }
                        if (fn.getBody().getNumAddresses() < body.getNumAddresses()) {
                            fn.setBody(body);
                        }
                    }
                    if (fn != null) {
                        String cc = resolveCallingConvention(fm, fs.abi(), hasAbiInternal);
                        if (cc != null && !cc.equals(fn.getCallingConventionName())) {
                            try {
                                fn.setCallingConvention(cc);
                            } catch (Exception ignored) {
                            }
                        }
                        if (fs.noReturn() || isKnownNoReturnName(fs.rawName())) {
                            fn.setNoReturn(true);
                            noreturnApplied++;
                        }
                        String comment = "Symbol: " + fs.rawName()
                            + (fs.sourceLoc().isEmpty() ? "" : "\nSource: " + fs.sourceLoc());
                        listing.setComment(sAddr, CommentType.PRE, comment);
                    }
                }

                // 4. Create 1-byte callee function stubs
                if (!stubsTsv.isEmpty()) {
                    try (BufferedReader br = Files.newBufferedReader(Path.of(stubsTsv), StandardCharsets.UTF_8)) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (line.isEmpty()) continue;
                            monitor.checkCancelled();
                            String[] parts = line.split("\t", 4);
                            if (parts.length < 2) continue;
                            long va = parseHexLong(parts[0]);
                            String rawName = parts[1];
                            String abi = parts.length >= 3 ? parts[2].trim() : "";
                            boolean noRet = parts.length >= 4 && "1".equals(parts[3].trim());
                            Address addr = space.getAddress(va + addrDelta);
                            if (!currentProgram.getMemory().contains(addr)) continue;
                            Function existingFn = fm.getFunctionContaining(addr);
                            if (existingFn != null) {
                                if (existingFn.getEntryPoint().equals(addr)
                                    && (noRet || isKnownNoReturnName(rawName))
                                    && !existingFn.hasNoReturn()) {
                                    existingFn.setNoReturn(true);
                                    noreturnApplied++;
                                }
                                continue;
                            }
                            String cleanName = sanitizeSymbolName(rawName);
                            try {
                                Function stub = fm.createFunction(
                                    cleanName,
                                    globalNs,
                                    addr,
                                    new AddressSet(addr, addr),
                                    SourceType.USER_DEFINED
                                );
                                if (stub != null) {
                                    String cc = resolveCallingConvention(fm, abi, hasAbiInternal);
                                    if (cc != null) {
                                        try {
                                            stub.setCallingConvention(cc);
                                        } catch (Exception ignored) {
                                        }
                                    }
                                    if (noRet || isKnownNoReturnName(rawName)) {
                                        stub.setNoReturn(true);
                                        noreturnApplied++;
                                    }
                                }
                                stubsCreated++;
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }

                // 5. Apply labels (closure refs, itabs, remaining symbols)
                if (!labelsTsv.isEmpty()) {
                    try (BufferedReader br = Files.newBufferedReader(Path.of(labelsTsv), StandardCharsets.UTF_8)) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (line.isEmpty()) continue;
                            monitor.checkCancelled();
                            int tab = line.indexOf('\t');
                            if (tab < 0) continue;
                            long va = parseHexLong(line.substring(0, tab));
                            String rawName = line.substring(tab + 1);
                            Address addr = space.getAddress(va + addrDelta);
                            if (!currentProgram.getMemory().contains(addr)) continue;
                            Symbol primary = st.getPrimarySymbol(addr);
                            if (primary != null && primary.getSource() == SourceType.USER_DEFINED) {
                                continue;
                            }
                            String cleanName = sanitizeSymbolName(rawName);
                            try {
                                Symbol sym = st.createLabel(addr, cleanName, globalNs, SourceType.USER_DEFINED);
                                if (sym != null && !sym.isPrimary()) {
                                    sym.setPrimary();
                                }
                                labelsApplied++;
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }

                // 6. Populate pre-decoded code & data edges into ReferenceManager
                if (!refsTsv.isEmpty()) {
                    try (BufferedReader br = Files.newBufferedReader(Path.of(refsTsv), StandardCharsets.UTF_8)) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (line.isEmpty()) continue;
                            monitor.checkCancelled();
                            String[] parts = line.split("\t", 3);
                            if (parts.length < 3) continue;
                            long fromVa = parseHexLong(parts[0]);
                            long toVa = parseHexLong(parts[1]);
                            RefType refType = switch (parts[2].trim()) {
                                case "call" -> RefType.UNCONDITIONAL_CALL;
                                case "indirect_call" -> RefType.COMPUTED_CALL;
                                case "jump" -> RefType.UNCONDITIONAL_JUMP;
                                case "data" -> RefType.DATA;
                                default -> null;
                            };
                            if (refType == null) continue;
                            Address fromAddr = space.getAddress(fromVa + addrDelta);
                            Address toAddr = space.getAddress(toVa + addrDelta);
                            if (!currentProgram.getMemory().contains(fromAddr)
                                || !currentProgram.getMemory().contains(toAddr)) {
                                continue;
                            }
                            try {
                                refMgr.addMemoryReference(fromAddr, toAddr, refType, SourceType.USER_DEFINED, 0);
                                refsApplied++;
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }

                // 7. Apply word-flattened C method prototypes
                if (!prototypesTsv.isEmpty()) {
                    FunctionSignatureParser sigParser = new FunctionSignatureParser(dtm, null);
                    try (BufferedReader br = Files.newBufferedReader(Path.of(prototypesTsv), StandardCharsets.UTF_8)) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (line.isEmpty()) continue;
                            monitor.checkCancelled();
                            int tab = line.indexOf('\t');
                            if (tab < 0) continue;
                            long fnVa = parseHexLong(line.substring(0, tab));
                            String protoStr = line.substring(tab + 1).trim();
                            while (protoStr.endsWith(";")) {
                                protoStr = protoStr.substring(0, protoStr.length() - 1).trim();
                            }
                            if (protoStr.isEmpty()) continue;
                            Address addr = space.getAddress(fnVa + addrDelta);
                            Function fn = fm.getFunctionAt(addr);
                            if (fn == null) continue;
                            try {
                                FunctionDefinitionDataType sig = sigParser.parse(null, protoStr);
                                if (sig != null) {
                                    ApplyFunctionSignatureCmd applyCmd = new ApplyFunctionSignatureCmd(
                                        addr,
                                        sig,
                                        SourceType.USER_DEFINED,
                                        true,
                                        FunctionRenameOption.NO_CHANGE
                                    );
                                    if (applyCmd.applyTo(currentProgram, monitor)) {
                                        prototypesApplied++;
                                    }
                                }
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }

                commit = true;
            } finally {
                currentProgram.endTransaction(tx, commit);
            }
        }

        // 6. Parallel decompilation
        List<Long> targetVas = new ArrayList<>();
        if (spec.has("decompile_targets") && spec.get("decompile_targets").isJsonArray()) {
            for (JsonElement el : spec.getAsJsonArray("decompile_targets")) {
                targetVas.add(parseHexLong(el.getAsString()));
            }
        }

        Map<Long, JsonObject> decompByVa = new LinkedHashMap<>();
        List<Function> funcsToDecompile = new ArrayList<>();
        Map<Address, Long> addrToElfVa = new HashMap<>();
        for (long va : targetVas) {
            Address addr = space.getAddress(va + addrDelta);
            Function fn = fm.getFunctionAt(addr);
            if (fn == null) {
                JsonObject missing = new JsonObject();
                missing.addProperty("va", String.format("0x%x", va));
                missing.addProperty("ghidra_address", addr.toString());
                missing.addProperty("error", "Function not present at address");
                decompByVa.put(va, missing);
            } else {
                funcsToDecompile.add(fn);
                addrToElfVa.put(addr, va);
            }
        }

        if (!funcsToDecompile.isEmpty()) {
            DecompileConfigurer configurer = (DecompInterface ifc) -> {
                DecompileOptions opts = new DecompileOptions();
                ifc.setOptions(opts);
                ifc.toggleCCode(true);
                ifc.toggleSyntaxTree(false);
                ifc.setSimplificationStyle("decompile");
            };

            DecompilerCallback<JsonObject> callback = new DecompilerCallback<>(currentProgram, configurer) {
                @Override
                public JsonObject process(DecompileResults results, TaskMonitor tm) {
                    Function f = results.getFunction();
                    Address entry = f.getEntryPoint();
                    Long vaObj = addrToElfVa.get(entry);
                    long va = vaObj != null ? vaObj : (entry.getOffset() - addrDelta);
                    JsonObject item = new JsonObject();
                    item.addProperty("va", String.format("0x%x", va));
                    item.addProperty("ghidra_address", String.format("0x%x", entry.getOffset()));
                    item.addProperty("name", f.getName());
                    item.addProperty("calling_convention", f.getCallingConventionName());
                    item.addProperty("body_bytes", f.getBody().getNumAddresses());
                    String pre = currentProgram.getListing().getComment(CommentType.PRE, entry);
                    if (pre != null) {
                        item.addProperty("comment", pre);
                    }
                    DecompiledFunction df = results.getDecompiledFunction();
                    if (results.decompileCompleted() && df != null) {
                        item.addProperty("signature", df.getSignature());
                        item.addProperty("c", df.getC());
                    } else {
                        item.addProperty("error", results.getErrorMessage());
                    }
                    return item;
                }
            };
            callback.setTimeout(decompileTimeout);
            try {
                List<JsonObject> results = ParallelDecompiler.decompileFunctions(callback, funcsToDecompile, monitor);
                for (JsonObject obj : results) {
                    if (obj != null && obj.has("va")) {
                        decompByVa.put(parseHexLong(obj.get("va").getAsString()), obj);
                    }
                }
            } finally {
                callback.dispose();
            }
        }

        if (!outputJson.isEmpty()) {
            JsonObject report = new JsonObject();
            report.addProperty("image_base", String.format("0x%x", imageBase));
            report.addProperty("addr_delta", String.format("0x%x", addrDelta));
            report.addProperty("labels_applied", labelsApplied);
            report.addProperty("stubs_created", stubsCreated);
            report.addProperty("functions_disassembled", functionsDisassembled);
            report.addProperty("functions_created", functionsCreated);
            report.addProperty("strings_defined", stringsDefined);
            report.addProperty("string_headers_defined", stringHeadersDefined);
            report.addProperty("refs_applied", refsApplied);
            report.addProperty("noreturn_applied", noreturnApplied);
            report.addProperty("prototypes_applied", prototypesApplied);
            report.addProperty("structs_imported", structsImported);
            report.addProperty("total_program_functions", fm.getFunctionCount());
            JsonArray arr = new JsonArray();
            for (long va : targetVas) {
                JsonObject item = decompByVa.get(va);
                if (item != null) arr.add(item);
            }
            report.add("functions", arr);
            Gson gson = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();
            Files.writeString(Path.of(outputJson), gson.toJson(report), StandardCharsets.UTF_8);
        }

        println(String.format(
            "diego complete: labels=%d stubs=%d disasm=%d created=%d strings=%d headers=%d refs=%d noreturn=%d protos=%d structs=%s decompiled=%d",
            labelsApplied, stubsCreated, functionsDisassembled, functionsCreated,
            stringsDefined, stringHeadersDefined, refsApplied, noreturnApplied, prototypesApplied,
            structsImported, funcsToDecompile.size()
        ));
    }

    private static DataType ensureGoStringDataType(DataTypeManager dtm) {
        List<DataType> matches = new ArrayList<>();
        dtm.findDataTypes("GoString", matches);
        for (DataType dt : matches) {
            if (dt.getLength() == 16) {
                return dt;
            }
        }
        StructureDataType stDt = new StructureDataType(CategoryPath.ROOT, "GoString", 0, dtm);
        stDt.add(PointerDataType.getPointer(CharDataType.dataType, 8), 8, "ptr", null);
        stDt.add(UnsignedLongLongDataType.dataType, 8, "len", null);
        return dtm.addDataType(stDt, DataTypeConflictHandler.DEFAULT_HANDLER);
    }

    private static String resolveCallingConvention(
        FunctionManager fm,
        String abi,
        boolean hasAbiInternal
    ) {
        if (abi == null || abi.isEmpty()) {
            return hasAbiInternal ? "abi-internal" : null;
        }
        return switch (abi) {
            case "go_abi_internal" -> fm.getCallingConvention("abi-internal") != null ? "abi-internal" : null;
            case "go_abi0" -> fm.getCallingConvention("abi0") != null ? "abi0" : null;
            case "win64" -> {
                if (fm.getCallingConvention("MSABI") != null) yield "MSABI";
                if (fm.getCallingConvention("__fastcall") != null) yield "__fastcall";
                yield null;
            }
            case "sysv" -> {
                if (fm.getCallingConvention("__stdcall") != null) yield "__stdcall";
                if (fm.getCallingConvention("__cdecl") != null) yield "__cdecl";
                yield null;
            }
            default -> null;
        };
    }

    private static boolean isKnownNoReturnName(String rawName) {
        if (rawName == null || rawName.isEmpty()) return false;
        String n = rawName.trim();
        if (n.endsWith(".abi0")) {
            n = n.substring(0, n.length() - 5);
        } else if (n.endsWith(".abiinternal")) {
            n = n.substring(0, n.length() - 12);
        }
        if (n.equals("runtime.gopanic")
            || n.startsWith("runtime.goPanic")
            || n.equals("runtime.throw")
            || n.startsWith("runtime.fatal")
            || n.startsWith("runtime.abort")
            || n.startsWith("runtime.exit")
            || n.equals("os.Exit")) {
            return true;
        }
        if (n.startsWith("runtime.panic")) {
            if (!n.startsWith("runtime.panicking") && !n.startsWith("runtime.panicdefer")) {
                return true;
            }
        }
        String base = n;
        while (base.startsWith("_") && !base.equals("_exit") && !base.startsWith("__cxa_")) {
            base = base.substring(1);
        }
        return n.equals("abort")
            || base.equals("abort")
            || n.equals("_exit")
            || n.equals("rust_begin_unwind")
            || n.endsWith("::rust_begin_unwind")
            || n.equals("__cxa_throw");
    }

    private static long parseHexLong(String s) {
        String clean = s.trim();
        if (clean.startsWith("0x") || clean.startsWith("0X")) {
            clean = clean.substring(2);
        }
        return Long.parseUnsignedLong(clean, 16);
    }

    private static String getStringOr(JsonObject obj, String key, String fallback) {
        if (!obj.has(key) || obj.get(key).isJsonNull()) return fallback;
        return obj.get(key).getAsString();
    }

    private static String sanitizeSymbolName(String raw) throws Exception {
        String clean = SymbolUtilities.replaceInvalidChars(raw, true);
        if (clean == null || clean.isEmpty()) {
            clean = "go_anon";
        }
        if (clean.length() > SAFE_SYMBOL_LEN) {
            byte[] digest = MessageDigest.getInstance("SHA-1").digest(raw.getBytes(StandardCharsets.UTF_8));
            String suffix = HexFormat.of().formatHex(digest, 0, 6);
            clean = clean.substring(0, SAFE_SYMBOL_LEN) + "_" + suffix;
        }
        return clean;
    }
}
