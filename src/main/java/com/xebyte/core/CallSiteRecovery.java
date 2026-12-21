package com.xebyte.core;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitorAdapter;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Recompute a single native body. Never use proximity as evidence of ownership. */
final class CallSiteRecovery {
    private static final int MAX_PATCH = 32;
    private static final int MAX_BODY = 65_536;
    private CallSiteRecovery() {}

    private static void require(boolean valid, String reason) {
        if (!valid) throw new IllegalArgumentException(reason);
    }

    private static Address address(Program p, String value) {
        require(value != null && !value.isBlank(), "Missing address");
        Address a = ServiceUtils.parseAddress(p, value);
        require(a != null && a.isMemoryAddress() && !a.getAddressSpace().isOverlaySpace(),
            "Invalid or overlay address");
        var block = p.getMemory().getBlock(a);
        require(block != null && block.isInitialized() && block.isExecute(), "Not executable code");
        return a;
    }

    private static Address directTarget(Program p, Address site) {
        Instruction i = p.getListing().getInstructionAt(site);
        require(i != null && i.getFlowType().isCall() && !i.getFlowType().isComputed()
            && i.getFlowOverride() == FlowOverride.NONE && i.getFlows().length == 1, "Expected direct call");
        Address target = i.getFlows()[0];
        require(p.getFunctionManager().getFunctionAt(target) != null, "Unknown target entry");
        boolean found = false;
        for (var ref : i.getReferencesFrom()) {
            if (!ref.getReferenceType().isCall()) continue;
            require(ref.getToAddress().equals(target), "Ambiguous call target");
            found = true;
        }
        require(found, "Missing call reference");
        return target;
    }

    private static boolean provenEntry(Program p, Address entry) {
        var refs = p.getReferenceManager();
        if (p.getSymbolTable().isExternalEntryPoint(entry)) return true;
        var it = refs.getReferencesTo(entry);
        while (it.hasNext()) {
            var ref = it.next();
            var source = p.getListing().getInstructionAt(ref.getFromAddress());
            if (source != null && source.getFlowType().isCall() && !source.getFlowType().isComputed()
                    && ref.getReferenceType().isCall() && p.getFunctionManager()
                        .getFunctionContaining(source.getAddress()) != null) return true;
        }
        return false;
    }

    static Map<String,Object> run(Program p, String callSite, String callerEntry,
                                  String repairStart, boolean preview) throws Exception {
        require(!AutoAnalysisManager.getAnalysisManager(p).isAnalyzing(), "Analysis still running");
        Address site = address(p, callSite);
        Address entry = address(p, callerEntry);
        require(entry.getAddressSpace().equals(site.getAddressSpace()), "Different address spaces");
        var manager = p.getFunctionManager();
        var owner = manager.getFunctionContaining(site);
        var caller = manager.getFunctionAt(entry);
        Address target = directTarget(p, site);
        var result = new LinkedHashMap<String,Object>();
        result.put("call_site", site.toString());
        result.put("target_address", target.toString());
        result.put("caller_entry", entry.toString());
        result.put("dry_run", preview);
        if (owner != null) {
            require(owner.equals(caller), "Call already belongs to another function");
            result.put("state", "already_owned");
            return result;
        }
        require(p.getListing().getInstructionAt(entry) != null, "Caller entry not decoded");
        require(caller != null ? !caller.isExternal() && !caller.isThunk()
            : manager.getFunctionContaining(entry) == null && provenEntry(p, entry),
            "Need an existing caller, an entry point or an independent direct call to the entry");
        AddressSet patch = null;
        if (repairStart != null && !repairStart.isBlank()) {
            Address start = address(p, repairStart);
            patch = decodeWindow(p, caller, start, site);
            result.put("repair_start", start.toString());
            result.put("repair_bytes", patch.getNumAddresses());
            if (preview) {
                result.put("state", "requires_redecode");
                result.put("body_verified", false);
                return result;
            }
            p.getListing().clearCodeUnits(start, patch.getMaxAddress(), false);
            var cmd = new DisassembleCommand(start, patch, true);
            cmd.enableCodeAnalysis(false);
            require(cmd.applyTo(p) && patch.equals(cmd.getDisassembledAddressSet()),
                "Native decode did not cover exact window");
        }
        AddressSetView body = checkedBody(p, entry, site, caller);
        require(patch == null || body.contains(patch), "Repair window outside recovered body");
        result.put("body_verified", true);
        result.put("added_bytes", body.getNumAddresses() - (caller == null ? 0 : caller.getBody().getNumAddresses()));
        result.put("state", preview ? "candidate" : caller == null ? "created" : "extended");
        if (preview) return result;
        if (caller == null) caller = manager.createFunction(null, entry, body, SourceType.ANALYSIS);
        else caller.setBody(body);
        require(caller != null && caller.equals(manager.getFunctionContaining(site))
            && target.equals(directTarget(p, site)) && caller.getBody().hasSameAddresses(body),
            "Native readback mismatch");
        return result;
    }

    private static AddressSetView checkedBody(Program p, Address entry, Address site,
                                               Function caller) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        var monitor = new TaskMonitorAdapter() {
            @Override public boolean isCancelled() {
                return super.isCancelled() || System.nanoTime() - deadline >= 0;
            }
            @Override public void checkCancelled() throws ghidra.util.exception.CancelledException {
                if (isCancelled()) throw new ghidra.util.exception.CancelledException();
            }
        };
        AddressSetView body = CreateFunctionCmd.getFunctionBody(monitor, p, entry);
        require(!monitor.isCancelled() && body != null && body.contains(site) && body.contains(entry)
            && body.getNumAddresses() <= MAX_BODY, "Call unreachable or traversal incomplete");
        require(caller == null || body.contains(caller.getBody()), "Would shrink existing function");
        require(p.getMemory().getExecuteSet().contains(body)
            && p.getMemory().getLoadedAndInitializedAddressSet().contains(body), "Invalid body memory");
        var overlaps = p.getFunctionManager().getFunctionsOverlapping(body);
        while (overlaps.hasNext()) require(overlaps.next().equals(caller), "Body overlaps another function");
        require(DirectCallRecovery.closedDecodedBody(p, body), "Incomplete or ambiguous control flow");
        var added = caller == null ? body : body.subtract(caller.getBody());
        var it = p.getListing().getInstructions(added, true);
        while (it.hasNext()) {
            var at = it.next().getAddress();
            if (at.equals(entry)) continue;
            require(!p.getSymbolTable().isExternalEntryPoint(at), "Independent entry in body");
            var refs = p.getReferenceManager().getReferencesTo(at);
            while (refs.hasNext()) {
                var r = refs.next();
                require(!r.getReferenceType().isCall() &&
                    (!r.getReferenceType().isFlow() || body.contains(r.getFromAddress())),
                    "Conflicting incoming flow");
            }
        }
        return body;
    }

    // Optional realignment only from a proved fall-through to an existing instruction boundary.
    // The native decoder must see straight-line flow across the entire small replacement.
    private static AddressSet decodeWindow(Program p, Function caller, Address start,
                                            Address site) throws Exception {
        var listing = p.getListing();
        var prev = listing.getInstructionBefore(start);
        require(caller != null && prev != null && caller.getBody().contains(prev.getAddress())
            && start.equals(prev.getFallThrough()) && start.equals(prev.getMaxAddress().next())
            && prev.getFlowOverride() == FlowOverride.NONE && !prev.isFallThroughOverridden()
            && listing.getInstructionContaining(start) == null && start.compareTo(site) < 0
            && start.getAddressSpace().equals(site.getAddressSpace()), "Unproven fall-through");
        require(p.getLanguage().getProcessor().toString().equalsIgnoreCase("x86"),
            "Realignment requires x86");
        var decoder = new PseudoDisassembler(p);
        Address cursor = start;
        while (listing.getInstructionAt(cursor) == null) {
            var next = decoder.disassemble(cursor);
            require(next != null && next.getFlowType() == RefType.FALL_THROUGH
                && next.getFallThrough() != null, "Ambiguous decode");
            cursor = next.getFallThrough();
            require(cursor.subtract(start) > 0 && cursor.subtract(start) <= MAX_PATCH
                && cursor.compareTo(site) <= 0, "No local resynchronization");
        }
        AddressSet patch = new AddressSet(start, cursor.previous());
        require(!p.getFunctionManager().getFunctionsOverlapping(patch).hasNext()
            && p.getMemory().getExecuteSet().contains(patch)
            && p.getMemory().getLoadedAndInitializedAddressSet().contains(patch),
            "Protected memory");
        for (Address a : patch.getAddresses(true)) {
            require(listing.getDefinedDataContaining(a) == null
                && !p.getSymbolTable().isExternalEntryPoint(a)
                && p.getBookmarkManager().getBookmarks(a).length == 0, "Protected data or bookmark");
            for (var sym : p.getSymbolTable().getSymbols(a))
                require(sym.getSource() == SourceType.DEFAULT, "Protected symbol");
            for (var type : CommentType.values())
                require(listing.getComment(type, a) == null, "Protected comment");
            var inbound = p.getReferenceManager().getReferencesTo(a);
            while (inbound.hasNext()) {
                var ref = inbound.next();
                require(patch.contains(ref.getFromAddress()) && ref.getSource() == SourceType.DEFAULT,
                    "Incoming reference to replaced bytes");
            }
            for (var ref : p.getReferenceManager().getReferencesFrom(a))
                require(ref.getSource() == SourceType.DEFAULT && patch.contains(ref.getToAddress()),
                    "Protected outgoing reference");
            var old = listing.getInstructionContaining(a);
            require(old == null || (old.getFlowOverride() == FlowOverride.NONE
                && !old.isFallThroughOverridden() && !old.isLengthOverridden()), "Instruction override");
        }
        return patch;
    }
}
