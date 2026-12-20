package com.xebyte.core;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitorAdapter;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/**
 * Bounded recovery of entries using native, concrete evidence.
 * The legacy direct-only contract remains available. The broader pass adds
 * typed function-pointer data, constant stores to typed slots, unique existing
 * computed-call references, and registered external entry points, plus bounded
 * stock disassembly of eligible undefined x86 entries. It does not invent an indirect call edge.
 */
final class DirectCallRecovery {
    // Includes each p-code operation, not just decoded instructions. Keep
    // the independent wall-clock, candidate and recursion bounds in force.
    private static final long MAX_SCANNED = 2_000_000;
    private static final long MAX_BODY_ADDRESSES = 65_536;
    private static final long MAX_NEW_DECODE_BYTES = 4096;
    private static final int MAX_CANDIDATES = 512;
    private static final int MAX_PASSES = 8;
    private static final int MAX_TYPE_DEPTH = 16;
    private static final String DIRECT = "decoded_direct_call";
    private static final String TYPED = "typed_function_pointer";
    private static final String COMPUTED = "native_computed_call_reference";
    private static final String ENTRY = "native_external_entry_point";
    private static final String STORE = "native_typed_pointer_store";

    private record Evidence(Address source, String kind) {}

    private static final class Scan {
        final Map<Address, Evidence> targets = new TreeMap<>();
        final Set<Address> examined;
        final Program program;
        final int capacity;
        final long budget;
        final long deadline;
        final boolean extended;
        long scanned;
        long instructions;
        long dataComponents;
        boolean bounded;

        Scan(Program program, Set<Address> examined, int capacity, long budget, long deadline, boolean extended) {
            this.program = program;
            this.examined = examined;
            this.capacity = capacity;
            this.budget = budget;
            this.deadline = deadline;
            this.extended = extended;
        }

        boolean step() {
            if (scanned >= budget || System.nanoTime() - deadline >= 0) {
                bounded = true;
                return false;
            }
            scanned++;
            return true;
        }

        void offer(Address target, Address source, String kind) {
            if (bounded || examined.contains(target) || targets.containsKey(target)
                    || !eligible(program, target, extended)) return;
            if (targets.size() >= capacity) {
                bounded = true;
                return;
            }
            targets.put(target, new Evidence(source, kind));
        }

        void scanInstructions(boolean extended) {
            for (Function function : program.getFunctionManager().getFunctions(true)) {
                if (!step()) return;
                var instructions = program.getListing().getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    if (bounded || !step()) return;
                    Instruction instruction = instructions.next();
                    instructionsCount();
                    if (extended && instruction.getFlowOverride()==FlowOverride.NONE) scanTypedStores(instruction);
                    if (bounded) return;
                    if (!instruction.getFlowType().isCall()
                            || instruction.getFlowOverride() != FlowOverride.NONE) continue;
                    if (!instruction.getFlowType().isComputed()) {
                        for (Address target : instruction.getFlows()) {
                            offer(target, instruction.getAddress(), DIRECT);
                        }
                    } else if (extended) {
                        // Only a unique native call reference, not a guessed
                        // register value or a data reference to a pointer slot.
                        Address target = null;
                        boolean ambiguous = false;
                        for (Reference ref : program.getReferenceManager().getReferencesFrom(instruction.getAddress())) {
                            if (!step()) return;
                            if (!ref.isMemoryReference() || !ref.getReferenceType().isCall()
                                    || ref.getSource() == SourceType.DEFAULT) continue;
                            if (target != null && !target.equals(ref.getToAddress())) {
                                ambiguous = true;
                                break;
                            }
                            target = ref.getToAddress();
                        }
                        if (!ambiguous && target != null) offer(target, instruction.getAddress(), COMPUTED);
                    }
                }
            }
        }

        private void instructionsCount() { instructions++; }

        /** Only a constant value written to a precisely defined native
         * function-pointer slot. No arbitrary memory or register propagation. */
        void scanTypedStores(Instruction instruction) {
            Map<Varnode,Varnode> constants=new HashMap<>();
            for (PcodeOp op:instruction.getPcode()) {
                if (!step()) return;
                if (op.getOpcode()==PcodeOp.STORE && op.getNumInputs()==3
                        && op.getInput(0).isConstant()
                        && (int)op.getInput(0).getOffset()==program.getAddressFactory().getDefaultAddressSpace().getSpaceID()) {
                    Varnode slotValue=constant(op.getInput(1),constants);
                    Varnode targetValue=constant(op.getInput(2),constants);
                    Address slot=FirmwareServiceEvidence.constantAddress(program,slotValue);
                    Address target=FirmwareServiceEvidence.constantAddress(program,targetValue);
                    if (slot!=null && target!=null && typedSlot(program,slot)) {
                        offer(target,instruction.getAddress(),STORE);
                    }
                }
                Varnode output=op.getOutput();
                // Absolute native memory writes may be represented as a
                // COPY with a RAM output instead of STORE.
                if (output!=null && output.isAddress()
                        && output.getAddress().getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace())
                        && output.getSize()==program.getDefaultPointerSize()
                        && op.getOpcode()==PcodeOp.COPY && op.getNumInputs()==1) {
                    Address slot=output.getAddress();
                    Address target=FirmwareServiceEvidence.constantAddress(program,constant(op.getInput(0),constants));
                    if (target!=null && typedSlot(program,slot)) offer(target,instruction.getAddress(),STORE);
                }
                if (output==null || !output.isUnique()) continue;
                constants.remove(output);
                if ((op.getOpcode()==PcodeOp.COPY || op.getOpcode()==PcodeOp.CAST) && op.getNumInputs()==1
                        && output.getSize()==op.getInput(0).getSize()) {
                    Varnode value=constant(op.getInput(0),constants);
                    if (value!=null) constants.put(output,value);
                }
            }
        }

        private Varnode constant(Varnode value,Map<Varnode,Varnode> constants) {
            return value.isConstant()?value:constants.get(value);
        }

        private boolean typedSlot(Program p,Address slot) {
            Data data=p.getListing().getDefinedDataContaining(slot);
            for (int depth=0;data!=null&&depth<MAX_TYPE_DEPTH;depth++) {
                if (data.getAddress().equals(slot) && data.isDefined()
                        && unwrap(data.getDataType()) instanceof Pointer pointer
                        && unwrap(pointer.getDataType()) instanceof FunctionDefinition
                        && data.getLength()==p.getDefaultPointerSize()) {
                    var block=p.getMemory().getBlock(slot);
                    return block!=null && block.isInitialized() && block.isWrite() && !block.isExternalBlock();
                }
                if (!data.isArray()&&!data.isStructure()) return false;
                long offset=slot.subtract(data.getAddress());
                if (offset<0||offset>Integer.MAX_VALUE) return false;
                data=data.getComponentContaining((int)offset);
            }
            return false;
        }


        void scanTypedData(Data data, int depth) {
            if (bounded || !step()) return;
            dataComponents++;
            if (!data.isDefined()) return;
            if (depth > MAX_TYPE_DEPTH) {
                bounded = true;
                return;
            }
            DataType type = unwrap(data.getDataType());
            if (type instanceof Pointer pointer && unwrap(pointer.getDataType()) instanceof FunctionDefinition
                    && data.getValue() instanceof Address target) {
                MemoryBlock sourceBlock = program.getMemory().getBlock(data.getAddress());
                if (sourceBlock == null || !sourceBlock.isInitialized() || sourceBlock.isExternalBlock()) return;
                boolean match = false;
                for (Reference ref : data.getValueReferences()) {
                    if (!step()) return;
                    if (ref.isMemoryReference() && ref.getReferenceType().isData()
                            && ref.getFromAddress().equals(data.getAddress())) {
                        if (!target.equals(ref.getToAddress())) return;
                        match = true;
                    }
                }
                if (match) offer(target, data.getAddress(), TYPED);
                return;
            }
            // Union interpretations are ambiguous. Only defined structure
            // members and array elements with a concrete function type count.
            if (type instanceof ghidra.program.model.data.Array array &&
                    array.getDataType() instanceof ghidra.program.model.data.ByteDataType) return;
            if (data.isStructure() || data.isArray()) {
                for (int i = 0; i < data.getNumComponents() && !bounded; i++) {
                    if (!step()) return;
                    Data child = data.getComponent(i);
                    if (child != null) scanTypedData(child, depth + 1);
                }
            }
        }

        void scanExtended() {
            var entries = program.getSymbolTable().getExternalEntryPointIterator();
            while (entries.hasNext() && !bounded) {
                if (!step()) return;
                Address target = entries.next();
                offer(target, target, ENTRY);
            }
            var data = program.getListing().getDefinedData(true);
            while (data.hasNext() && !bounded) scanTypedData(data.next(), 0);
        }
    }

    private static DataType unwrap(DataType type) {
        for (int i = 0; i < MAX_TYPE_DEPTH && type instanceof TypeDef alias; i++) {
            type = alias.getBaseDataType();
        }
        return type;
    }

    static Map<String, Object> run(Program program, boolean dryRun,
                                   int maxCandidates, int maxPasses) throws Exception {
        return run(program, dryRun, maxCandidates, maxPasses, false);
    }

    static Map<String, Object> run(Program program, boolean dryRun,
                                   int maxCandidates, int maxPasses, boolean extended) throws Exception {
        if (maxCandidates < 1 || maxCandidates > MAX_CANDIDATES ||
                maxPasses < 1 || maxPasses > MAX_PASSES) {
            throw new IllegalArgumentException("Invalid function recovery bounds");
        }
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        FunctionManager manager = program.getFunctionManager();
        List<Map<String, Object>> results = new ArrayList<>();
        Set<Address> examined = new HashSet<>();
        long scanned = 0;
        long instructions = 0;
        long dataComponents = 0;
        int created = 0;
        int passes = 0;
        boolean bounded = false;
        boolean converged = false;
        int decodedEntries = 0;
        int unresolvedEntries = 0;
        for (int pass = 0; pass < maxPasses; pass++) {
            passes++;
            Scan scan = new Scan(program, examined, maxCandidates - examined.size(),
                    MAX_SCANNED - scanned, deadline, extended);
            scan.scanInstructions(extended);
            if (extended && !scan.bounded) scan.scanExtended();
            scanned += scan.scanned;
            instructions += scan.instructions;
            dataComponents += scan.dataComponents;
            bounded |= scan.bounded;
            int passCreated = 0;
            for (var entry : scan.targets.entrySet()) {
                if (System.nanoTime() - deadline >= 0) {
                    bounded = true;
                    break;
                }
                Address target = entry.getKey();
                Evidence evidence = entry.getValue();
                examined.add(target);
                if (manager.getFunctionContaining(target) != null) {
                    results.add(record(program, target, evidence, "rejected", "target became covered"));
                    continue;
                }
                // Native body traversal is itself cancellable; never accept
                // a partial body returned after the time budget expires.
                long bodyDeadline = Math.min(deadline, System.nanoTime() + TimeUnit.SECONDS.toNanos(2));
                TaskMonitorAdapter monitor = new TaskMonitorAdapter() {
                    @Override public boolean isCancelled() {
                        return super.isCancelled() || System.nanoTime() - bodyDeadline >= 0;
                    }
                    @Override public void checkCancelled() throws ghidra.util.exception.CancelledException {
                        if (isCancelled()) throw new ghidra.util.exception.CancelledException();
                    }
                    @Override public void checkCanceled() throws ghidra.util.exception.CancelledException {
                        checkCancelled();
                    }
                };
                AddressSetView decodedRegion = null;
                if (program.getListing().getInstructionAt(target) == null) {
                    if (!extended || !eligible(program,target,true)) {
                        results.add(record(program,target,evidence,"rejected","entry no longer eligible"));
                        continue;
                    }
                    if (dryRun) {
                        results.add(record(program,target,evidence,"candidate","native entry evidence; bounded disassembly required"));
                        continue;
                    }
                    decodedRegion = decodeEntry(program,target,monitor);
                    if (monitor.isCancelled()) bounded=true;
                    if (decodedRegion == null) {
                        unresolvedEntries++;
                        results.add(record(program,target,evidence,"rejected","native entry could not be decoded within the undefined executable region"));
                        continue;
                    }
                    decodedEntries++;
                }
                AddressSetView body = CreateFunctionCmd.getFunctionBody(monitor, program, target);
                String reason = monitor.isCancelled() ? "native body traversal budget exhausted"
                        : rejectBody(program, target, body);
                if (decodedRegion != null && (reason != null || !decodedRegion.contains(body) ||
                        !body.contains(decodedRegion) || !closedDecodedBody(program,body))) {
                    // The surrounding adapter transaction must roll back a
                    // partial decode; otherwise a later pass could accept it
                    // as previously decoded evidence.
                    throw new IllegalStateException("Newly decoded entry has an unverified body boundary at "+target);
                }
                if (monitor.isCancelled()) bounded = true;
                if (reason != null) {
                    results.add(record(program, target, evidence, "rejected", reason));
                    continue;
                }
                if (dryRun) {
                    results.add(record(program, target, evidence, "candidate", evidence.kind()));
                } else {
                    Function function = manager.createFunction(null, target, body, SourceType.ANALYSIS);
                    if (function == null || !function.getEntryPoint().equals(target)) {
                        throw new IllegalStateException("Function creation not verified at " + target);
                    }
                    passCreated++;
                    created++;
                    results.add(record(program, target, evidence, "created", evidence.kind()));
                }
            }
            if (dryRun || passCreated == 0) {
                converged = !bounded && !dryRun && unresolvedEntries==0;
                break;
            }
            if (bounded || examined.size() >= maxCandidates || scanned >= MAX_SCANNED || pass + 1 == maxPasses) {
                bounded = true;
                break;
            }
        }
        return JsonHelper.mapOf("success", true, "program", program.getName(),
                "dry_run", dryRun, "created", created, "passes", passes,
                "scanned_instructions", instructions, "scanned_data_components", dataComponents,
                "scanned_evidence_items", scanned, "bounded", bounded,
                "decoded_entries", decodedEntries, "unresolved_entries", unresolvedEntries,
                "converged", converged, "evidence_kind", extended ? "native_function_evidence" : DIRECT,
                "results", results);
    }

    private static boolean eligible(Program program, Address target, boolean allowUndefined) {
        MemoryBlock block = program.getMemory().getBlock(target);
        if (block==null || !block.isExecute() || !block.isInitialized() || block.isExternalBlock() ||
                block.isOverlay() || program.getFunctionManager().getFunctionContaining(target)!=null) return false;
        if(program.getListing().getInstructionAt(target)!=null) return true;
        // Only a supported native x86 context and an existing concrete entry
        // witness may seed disassembly. Never clear a defined listing unit.
        return allowUndefined && java.util.Set.of("x86:LE:32:default","x86:LE:64:default").contains(program.getLanguageID().toString()) &&
            program.getListing().getInstructionContaining(target)==null &&
            program.getListing().getDefinedDataContaining(target)==null &&
            program.getListing().getUndefinedDataAt(target)!=null;
    }

    private static AddressSetView decodeEntry(Program p,Address target,TaskMonitorAdapter monitor) throws Exception {
        var block=p.getMemory().getBlock(target);
        Address end=target.addNoWrap(Math.min(MAX_NEW_DECODE_BYTES-1,block.getEnd().subtract(target)));
        var undefined=p.getListing().getUndefinedRanges(new AddressSet(target,end),true,monitor);
        var range=undefined.getRangeContaining(target);
        if(range==null) return null;
        var allowed=new AddressSet(target,range.getMaxAddress());
        if(p.getFunctionManager().getFunctionsOverlapping(allowed).hasNext()) return null;
        // Use the stock disassembler on one evidence-seeded bounded region.
        // Disable automatic analysis; the managed job owns subsequent passes.
        var command=new DisassembleCommand(target,allowed,true);
        command.enableCodeAnalysis(false);
        boolean applied=command.applyTo(p,monitor);
        var decoded=command.getDisassembledAddressSet();
        if(!applied || decoded==null || decoded.isEmpty() || monitor.isCancelled() ||
                p.getListing().getInstructionAt(target)==null)
            throw new IllegalStateException("Native disassembly not verified at "+target);
        if(!allowed.contains(decoded)) throw new IllegalStateException("Native disassembly escaped evidence region");
        return decoded;
    }

    private static boolean closedDecodedBody(Program p,AddressSetView body) {
        // Do not turn a decode stopped by the resource boundary into a
        // complete function. Known tail targets are accepted, unknown exits aren't.
        var it=p.getListing().getInstructions(body,true);
        boolean terminal=false;
        while(it.hasNext()) {
            var instruction=it.next();
            Address fall=instruction.getFallThrough();
            if(fall!=null && (!body.contains(fall) || p.getListing().getInstructionAt(fall)==null)) return false;
            var flow=instruction.getFlowType();
            if(flow.isJump() && !flow.isCall()) {
                if(flow.isComputed()) return false;
                for(Address to:instruction.getFlows()) {
                    if(!body.contains(to) && p.getFunctionManager().getFunctionAt(to)==null) return false;
                }
            }
            terminal|=flow.isTerminal() || (flow.isJump() && fall==null && !flow.isComputed());
        }
        return terminal;
    }

    private static String rejectBody(Program program, Address target, AddressSetView body) {
        if (!eligible(program, target,false)) return "target no longer eligible";
        if (body == null || !body.contains(target) || body.getNumAddresses() > MAX_BODY_ADDRESSES) {
            return "invalid or excessive native function body";
        }
        AddressSet executable = new AddressSet(program.getMemory().getExecuteSet());
        AddressSetView initialized = program.getMemory().getLoadedAndInitializedAddressSet();
        if (!executable.contains(body) || !initialized.contains(body)) return "body outside initialized executable memory";
        if (program.getFunctionManager().getFunctionsOverlapping(body).hasNext()) return "overlap with existing function";
        return null;
    }

    private static Map<String, Object> record(Program program, Address target, Evidence evidence,
                                               String state, String reason) {
        Map<String, Object> result = new java.util.LinkedHashMap<>(ServiceUtils.addressToJson(target, program));
        result.put("source", evidence.source().toString());
        if (evidence.kind().equals(DIRECT)) result.put("caller", evidence.source().toString());
        result.put("evidence_kind", evidence.kind());
        result.put("state", state);
        result.put("reason", reason);
        return result;
    }

    private DirectCallRecovery() {}
}
