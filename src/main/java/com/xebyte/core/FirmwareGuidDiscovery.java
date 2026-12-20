package com.xebyte.core;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.Application;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Recognize known GUID bytes at existing native data-reference destinations.
 * Only refine undefined storage. Never rename symbols or infer calls.
 * Caller owns the transaction; an insertion/readback error rolls back all edits.
 */
public final class FirmwareGuidDiscovery {
    private static final String GUID = "/UefiBaseType.h/EFI_GUID";
    private static final int MAX_DESTINATIONS=65_536, MAX_REFERENCES=250_000, MAX_MATCHES=2048;
    private static final int MAX_DATABASE_BYTES=2*1024*1024;
    private record Match(Address address, UUID guid, String name, Address from, String state) {}
    // A compact prefix filter avoids decoding every offset of a memory block.
    // Only UUIDUtils supplies names and determines database membership.
    private record Database(BitSet prefixes,String digest) {}
    private static volatile Database cached;

    private static Database database() throws Exception {
        var file=Application.getModuleDataFile("ghidra-firmware-utils","guids.csv").getFile(true);
        byte[] bytes;
        try (var in=Files.newInputStream(file.toPath())) {
            bytes=in.readNBytes(MAX_DATABASE_BYTES+1);
        }
        if (bytes.length==0 || bytes.length>MAX_DATABASE_BYTES)
            throw new IllegalStateException("Native GUID database outside bounds");
        String digest=sha(bytes);
        Database previous=cached;
        if (previous!=null && previous.digest().equals(digest)) return previous;
        if (!FirmwareGuidCodec.available()) throw new IllegalStateException("Firmware Utils unavailable");
        if (previous!=null) throw new IllegalStateException("GUID database changed; restart this worker");
        var prefixes=new BitSet();
        for (String line:new String(bytes,StandardCharsets.UTF_8).split("\\R")) {
            int comma=line.indexOf(',');
            if (comma!=36 || line.length()>1024) throw new IllegalStateException("Invalid native GUID database row");
            UUID id=UUID.fromString(line.substring(0,comma));
            String name=line.substring(comma+1);
            if (name.isBlank() || name.chars().anyMatch(Character::isISOControl))
                throw new IllegalStateException("Invalid native GUID database name");
            if (!name.equals(FirmwareGuidCodec.lookup(id)))
                throw new IllegalStateException("Firmware Utils GUID database mismatch");
            prefixes.set((int)(id.getMostSignificantBits()>>>32)&0xfffff);
        }
        Database loaded=new Database(prefixes,digest);
        cached=loaded;
        return loaded;
    }

    private static String sha(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static boolean eligibleBlock(Program p, MemoryBlock b) {
        return b!=null && b.isLoaded() && b.isInitialized() &&
            !b.isExternalBlock() && !b.isOverlay() &&
            b.getStart().getAddressSpace().equals(p.getAddressFactory().getDefaultAddressSpace());
    }

    private static UUID guid(Program p, Address address) throws Exception {
        byte[] bytes=new byte[16];
        if (p.getMemory().getBytes(address,bytes)!=16)
            throw new IllegalStateException("Native GUID bytes incomplete");
        return FirmwareGuidCodec.decode(bytes,0);
    }

    static boolean occupied(Program p,Address start,int size,Address a) {
        var data=p.getListing().getDefinedDataContaining(a);
        if(data==null)return false;
        if(!(data.getDataType() instanceof Undefined) || data.getMinAddress().compareTo(start)<0 ||
                data.getMaxAddress().subtract(start)>=size)return true;
        // A placeholder with explicit metadata is not disposable.
        if(data.getReferencesFrom().length!=0 || data.getNames().length!=0)return true;
        for(var kind:ghidra.program.model.listing.CommentType.values())
            if(data.getComment(kind)!=null)return true;
        return false;
    }

    static void define(Program p,Address start,DataType type) throws Exception {
        DataUtilities.createData(p,start,type,type.getLength(),false,
            DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
    }

    // Compilers copy GUIDs in chunks. A native read of the second word is
    // compatible with the object. Preserve explicit labels and analyst references.
    private static boolean safeInteriorReferences(Program p,Address a) {
        var symbol=p.getSymbolTable().getPrimarySymbol(a);
        if(symbol!=null && !symbol.isDynamic())return false;
        for(var ref:p.getReferenceManager().getReferencesTo(a)) {
            var source=ref.getSource();
            if((source!=SourceType.DEFAULT && source!=SourceType.ANALYSIS) ||
                !ref.isMemoryReference() || !ref.getReferenceType().isData() ||
                p.getListing().getInstructionAt(ref.getFromAddress())==null ||
                p.getFunctionManager().getFunctionContaining(ref.getFromAddress())==null)return false;
        }
        return true;
    }

    private static String state(Program p,Address start,DataType type) {
        var listing=p.getListing();
        var current=listing.getDefinedDataAt(start);
        if (current!=null && current.getLength()==16 &&
            GUID.equals(current.getDataType().getPathName()) &&
            current.getDataType().isEquivalent(type))
            return staticConflict(p,start,16)==null ? "typed" : "blocked";
        return conflict(p, start) == null ? "eligible" : "blocked";
    }

    // A GUID referenced as an ABI argument can coexist with stray disassembly.
    // This is read-only byte evidence. It never authorizes clearing code or defining data.
    static boolean referencedBytes(Program p, Address start) throws Exception {
        return isolatedRange(p,start,16,true) && knownGuid(p,start);
    }

    static boolean knownGuid(Program p, Address start) throws Exception {
        database();
        return FirmwareGuidCodec.lookup(guid(p,start))!=null;
    }

    // Only for a concrete address from a verified service argument. Native
    // p-code may supply the pointer without creating a listing reference.
    static boolean abiGuidBytes(Program p, Address start) throws Exception {
        return isolatedRange(p,start,16,false) && knownGuid(p,start);
    }

    static boolean isolatedRange(Program p, Address start, int size, boolean requireReference) {
        if (size<1 || size>24) return false;
        if (start == null || p.getLanguage().isBigEndian()) return false;
        MemoryBlock block = p.getMemory().getBlock(start);
        if (!eligibleBlock(p, block) || block.getEnd().subtract(start) < size-1) return false;
        Address end = start.add(size-1);
        boolean read = false;
        int checked = 0;
        for (int i=0; i<size; i++) {
            Address a=start.add(i);
            if (p.getFunctionManager().getFunctionContaining(a)!=null ||
                    p.getSymbolTable().isExternalEntryPoint(a)) return false;
            var inst=p.getListing().getInstructionContaining(a);
            if (inst!=null && (inst.getMinAddress().compareTo(start)<0 || inst.getMaxAddress().compareTo(end)>0 ||
                inst.getFlowOverride()!=ghidra.program.model.listing.FlowOverride.NONE ||
                inst.isLengthOverridden() || inst.isFallThroughOverridden() ||
                (inst.getFallFrom()!=null && inst.getFallFrom().compareTo(start)<0) ||
                (inst.getFallThrough()!=null && inst.getFallThrough().compareTo(end)>0))) return false;
            for (var ref : p.getReferenceManager().getReferencesTo(a)) {
                if (++checked > 4096 || ref.getReferenceType().isFlow() || ref.getReferenceType().isWrite()) return false;
                if (i==0 && ref.isMemoryReference() && ref.getReferenceType().isData() &&
                    p.getListing().getInstructionAt(ref.getFromAddress())!=null &&
                    p.getFunctionManager().getFunctionContaining(ref.getFromAddress())!=null) read=true;
            }
        }
        return read || !requireReference;
    }

    // A type describes the layout, not whether the value stays constant.
    // References can arrive after early typing. Check the entire object again
    // before treating its bytes as a static argument or a relation endpoint.
    static String staticConflict(Program p,Address start,int size) {
        if (start==null || size<1) return "invalid storage";
        var block=p.getMemory().getBlock(start);
        if (!eligibleBlock(p,block) || block.getEnd().subtract(start)<size-1L)
            return "unmapped or truncated storage at "+start;
        int checked=0;
        for (int i=0;i<size;i++) {
            Address a=start.add(i);
            if (p.getListing().getInstructionContaining(a)!=null ||
                p.getFunctionManager().getFunctionContaining(a)!=null ||
                p.getSymbolTable().isExternalEntryPoint(a)) return "code or entry point at "+a;
            for (var ref:p.getReferenceManager().getReferencesTo(a)) {
                if (++checked>4096) return "reference limit at "+a;
                if (ref.getReferenceType().isWrite())
                    return "write to "+a+" from "+ref.getFromAddress();
                if (ref.getReferenceType().isFlow()) return "control flow target at "+a;
            }
        }
        return null;
    }

    private static String conflict(Program p, Address start) {
        String conflict=staticConflict(p,start,16);
        if (conflict!=null) return conflict;
        for (int i=0; i<16; i++) {
            Address a = start.add(i);
            if (occupied(p,start,16,a)) return "protected data or metadata at " + a;
            if (i>0 && !safeInteriorReferences(p,a)) return "protected symbol or reference at " + a;
        }
        return null;
    }

    // The durable job journal keeps only one sample. Prioritize a blocker
    // without changing the order or content hashed for evidence readback.
    static List<Map<String,Object>> samples(List<Map<String,Object>> evidence) {
        return evidence.stream()
            .sorted(java.util.Comparator.comparing(row -> !"blocked".equals(row.get("state"))))
            .limit(16).toList();
    }

    private record Scan(TreeMap<Address,Match> matches, boolean bounded) {}

    // Before the archive type is available, consider only untouched executable
    // storage. The normal discovery stage also verifies previously typed GUIDs.
    private static Scan scan(Program p, DataType type, TaskMonitor monitor) throws Exception {
        boolean early=type==null;
        var matches=new TreeMap<Address,Match>();
        var memory=p.getMemory();
        var refs=p.getReferenceManager();
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(15);
        int destinations=0,references=0;
        boolean bounded=false;
        var it=refs.getReferenceDestinationIterator(memory.getLoadedAndInitializedAddressSet(),true);
        while(it.hasNext()) {
            monitor.checkCancelled();
            if (++destinations>MAX_DESTINATIONS || System.nanoTime()-deadline>=0) {bounded=true;break;}
            Address a=it.next();
            MemoryBlock block=memory.getBlock(a);
            if (!eligibleBlock(p,block) || block.getEnd().subtract(a)<15) continue;
            if (early && !block.isExecute()) continue;
            UUID id=guid(p,a);
            String name=FirmwareGuidCodec.lookup(id);
            if (name==null || id.equals(new UUID(0,0))) continue;
            Address from=null;
            boolean flowTarget=false;
            var incoming=refs.getReferencesTo(a);
            while(incoming.hasNext()) {
                if (++references>MAX_REFERENCES || System.nanoTime()-deadline>=0) {bounded=true;break;}
                var r=incoming.next();
                Address f=r.getFromAddress();
                if(r.getReferenceType().isFlow())flowTarget=true;
                if (r.isMemoryReference() && r.getReferenceType().isData() && !r.getReferenceType().isWrite() &&
                    p.getListing().getInstructionAt(f)!=null &&
                    p.getFunctionManager().getFunctionContaining(f)!=null &&
                    (from==null || f.compareTo(from)<0)) from=f;
            }
            if (bounded) break;
            if (from==null) continue;
            if (matches.size()>=MAX_MATCHES) {bounded=true;break;}
            if (early) {
                if (!flowTarget && conflict(p,a)==null && EarlyGuids.untouched(p,a))
                    matches.put(a,new Match(a,id,name,from,"eligible"));
            } else {
                matches.put(a,new Match(a,id,name,from,flowTarget?"blocked":state(p,a,type)));
            }
        }
        return new Scan(matches,bounded);
    }

    // ScalarOperandAnalyzer emits references two priority steps before
    // OperandReferenceAnalyzer speculatively disassembles their destinations.
    // Schedule once per initial firmware analysis, never as a global analyzer.
    private static final class EarlyGuids extends AbstractAnalyzer {
        private volatile Exception failure;

        EarlyGuids() {
            super("Referenced firmware GUIDs","Protect known data before operand disassembly",
                AnalyzerType.BYTE_ANALYZER);
            setPriority(AnalysisPriority.REFERENCE_ANALYSIS.before());
        }

        @Override public boolean added(Program p, AddressSetView set, TaskMonitor monitor, MessageLog log) {
            try {
                try { database(); }
                catch (java.io.IOException | IllegalStateException unavailable) {
                    log.appendMsg(getName(),"Skipping early GUID typing: "+unavailable.getMessage());
                    return false;
                }
                var plan=scan(p,null,monitor);
                if (plan.bounded() || plan.matches().isEmpty()) return true;
                monitor.checkCancelled();
                var type=FirmwareUefiTypes.initialGuidType(p);
                if (type==null) return true;
                for (var m:plan.matches().values()) {
                    monitor.checkCancelled();
                    if (!"eligible".equals(state(p,m.address(),type)) || !untouched(p,m.address())) continue;
                    define(p,m.address(),type);
                    if (!"typed".equals(state(p,m.address(),type)) || !m.guid().equals(guid(p,m.address())))
                        throw new IllegalStateException("Early GUID readback failed");
                }
                return true;
            } catch (Exception ex) {
                failure=ex;
                return false;
            }
        }

        private static boolean untouched(Program p,Address start) {
            var listing=p.getListing();
            for (int i=0;i<16;i++) {
                var a=start.add(i);
                if (listing.getDefinedDataContaining(a)!=null) return false;
                for (var s:p.getSymbolTable().getSymbols(a)) if (!s.isDynamic()) return false;
                for (var kind:ghidra.program.model.listing.CommentType.values())
                    if (listing.getComment(kind,a)!=null) return false;
                for (var ref:p.getReferenceManager().getReferencesTo(a))
                    if (ref.getSource()!=SourceType.ANALYSIS && ref.getSource()!=SourceType.DEFAULT) return false;
            }
            return true;
        }
    }

    public static Map<String,Object> startAnalysis(AutoAnalysisManager manager,TaskMonitor monitor) {
        var p=manager.getProgram();
        EarlyGuids early=null;
        if (FirmwareUefiTypes.hasProvenance(p) && !ghidra.program.util.GhidraProgramUtilities.isAnalyzed(p)) {
            early=new EarlyGuids();
            manager.scheduleOneTimeAnalysis(early,p.getMemory().getLoadedAndInitializedAddressSet());
        }
        manager.startAnalysis(monitor);
        // Ghidra consumes analyzer errors. Propagate failures to the owning transaction.
        if (early!=null && early.failure!=null)
            throw new IllegalStateException("Initial firmware GUID analysis failed",early.failure);
        if (early==null || !Boolean.parseBoolean(System.getenv("GHIDRA_MCP_AUTO_UEFI"))) return Map.of();
        try {
            monitor.checkCancelled();
            var typing=FirmwareUefiTypes.run(p,false);
            if (!Boolean.TRUE.equals(typing.get("complete")))
                return JsonHelper.mapOf("complete",false,"typing",typing);
            var tables=FirmwareTablePropagation.run(p,false);
            monitor.checkCancelled();
            var guids=run(p,false);
            return JsonHelper.mapOf("complete",Boolean.TRUE.equals(tables.get("complete")) &&
                Boolean.TRUE.equals(guids.get("complete")),"typing",typing,"tables",tables,"guids",guids);
        } catch (Exception ex) {
            throw new IllegalStateException("Automatic UEFI analysis failed: "+ex.getMessage(),ex);
        }
    }

    // UEFIHelper's broader byte search is useful even without a native xref.
    // Keep these hits separate from the typed evidence and the relation graph.
    // Read each chunk with a 15-byte lookahead so windows crossing a boundary
    // are tested once, including the final complete window of a block.
    private static Map<String,Object> unreferenced(Program p,Database db) {
        final int chunk=64*1024, limit=8*1024*1024;
        var buffer=new byte[chunk+15];
        var samples=new ArrayList<Map<String,Object>>();
        int scanned=0,decoded=0;
        boolean bounded=false;
        var memory=p.getMemory();
        outer: for (var block:memory.getBlocks()) {
            if (!eligibleBlock(p,block) || !block.isRead() || block.getSize()<16) continue;
            long windows=block.getSize()-15;
            for (long offset=0;offset<windows;offset+=chunk) {
                int count=(int)Math.min(Math.min(chunk,windows-offset),limit-scanned);
                if (count<=0) { bounded=true; break outer; }
                Address start=block.getStart().add(offset);
                try {
                    if (memory.getBytes(start,buffer,0,count+15)!=count+15) { bounded=true; break outer; }
                } catch (ghidra.program.model.mem.MemoryAccessException unreadable) {
                    bounded=true; break outer;
                }
                for (int i=0;i<count;i++) {
                    scanned++;
                    int prefix=(buffer[i]&255) | ((buffer[i+1]&255)<<8) | ((buffer[i+2]&15)<<16);
                    if (!db.prefixes().get(prefix)) continue;
                    if (prefix==0 && java.util.Arrays.equals(buffer,i,i+16,ZERO,0,16)) continue;
                    if (++decoded>MAX_DESTINATIONS) { bounded=true; break outer; }
                    var id=FirmwareGuidCodec.decode(buffer,i);
                    var name=FirmwareGuidCodec.lookup(id);
                    if (name==null) continue;
                    var at=start.add(i);
                    if (p.getReferenceManager().hasReferencesTo(at) || conflict(p,at)!=null) continue;
                    if (samples.size()>=8) { bounded=true; break outer; }
                    samples.add(JsonHelper.mapOf("address",at.toString(),"address_space",at.getAddressSpace().getName(),
                        "guid",id.toString(),"database_name",name));
                }
            }
        }
        return JsonHelper.mapOf("samples",samples,"bounded",bounded,"windows_scanned",scanned,
            "evidence_kind","unreferenced_guid_bytes","read_only",true);
    }

    private static final byte[] ZERO=new byte[16];

    static Map<String,Object> run(Program p,boolean verifyOnly) throws Exception {
        var entry=FirmwareUefiTypes.run(p,true);
        if (entry.get("complete")!=Boolean.TRUE)
            return JsonHelper.mapOf("success",true,"path",p.getDomainFile().getPathname(),"program",p.getName(),
                "verify_only",verifyOnly,"complete",false,"changed",false,"reason","Verified UEFI entry types required");
        DataType type=p.getDataTypeManager().getDataType(GUID);
        if (type==null || type.getLength()!=16) throw new IllegalStateException("Verified EFI_GUID type unavailable");
        var db=database();
        var plan=scan(p,type,TaskMonitor.DUMMY);
        var matches=plan.matches();
        boolean bounded=plan.bounded();
        // Never mutate based on a truncated candidate plan.
        if (bounded) return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
            "verify_only",verifyOnly,"complete",false,"changed",false,"reason","Native GUID discovery budget reached",
            "bounded",true,"candidate_count",matches.size());
        int created=0,typed=0,blocked=0,eligible=0;
        List<Map<String,Object>> evidence=new ArrayList<>();
        var blockedAddresses = new java.util.IdentityHashMap<Map<String,Object>,Address>();
        for (Match m:matches.values()) {
            String state=m.state();
            if ("eligible".equals(state) && !verifyOnly) {
                if (!"eligible".equals(state(p,m.address(),type)))
                    throw new IllegalStateException("GUID candidate overlap changed during apply");
                define(p,m.address(),type);
                if (!"typed".equals(state(p,m.address(),type)))
                    throw new IllegalStateException("Native GUID type readback failed");
                state="typed";
                created++;
            }
            if ("typed".equals(state)) typed++;
            else if ("blocked".equals(state)) blocked++;
            else eligible++;
            evidence.add(JsonHelper.mapOf("address",m.address().toString(),"address_space",m.address().getAddressSpace().getName(),
                "guid",m.guid().toString(),"database_name",m.name(),"referenced_from",m.from().toString(),
                "reference_space",m.from().getAddressSpace().getName(),"state",state));
            if ("blocked".equals(state)) blockedAddresses.put(evidence.get(evidence.size()-1), m.address());
        }
        String digest=sha(JsonHelper.toJson(JsonHelper.mapOf("entry_signature_sha256",entry.get("signature_sha256"),
            "database_sha256",db.digest(),"matches",evidence)).getBytes(StandardCharsets.UTF_8));
        var samples = samples(evidence);
        for (var sample : samples) {
            if (!"blocked".equals(sample.get("state"))) continue;
            Address blockedAddress = blockedAddresses.get(sample);
            sample.put("read_only_guid_candidate", referencedBytes(p, blockedAddress));
            String reason = conflict(p, blockedAddress);
            sample.put("reason", reason != null ? reason : "control flow target");
            var summary=FirmwareWriteEvidence.summarize(p,blockedAddress);
            if (!summary.isEmpty()) {
                sample.put("write_addressing",summary);
                // Hand bounds each diagnostic sample independently of the digest.
                if (JsonHelper.toJson(sample).getBytes(StandardCharsets.UTF_8).length>2048)
                    sample.remove("write_addressing");
            }
        }
        return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
            "verify_only",verifyOnly,"complete",eligible==0 && blocked==0,"changed",created>0,"bounded",false,
            "candidate_count",matches.size(),"typed_count",typed,"blocked_count",blocked,"eligible_count",eligible,
            "created_count",created,"evidence_sha256",digest,"database_sha256",db.digest(),
            "evidence_kind","known_guid_bytes_with_native_data_reference","resolved_calls",0,
            "samples",samples,"unreferenced_guids",unreferenced(p,db));
    }

    private FirmwareGuidDiscovery() {}
}
