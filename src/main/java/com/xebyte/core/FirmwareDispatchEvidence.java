package com.xebyte.core;

import ghidra.program.model.listing.Program;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/** Dispatch expressions remain predicates/ordering constraints, not CALLs.
 * Read only the verified native FFS provenance already in the Program DB.
 */
final class FirmwareDispatchEvidence {
    record Inventory(String container,String fileGuid,boolean complete,List<Map<?,?>> expressions,
                     List<String> orderGuids,List<String> pushGuids) {}

    static Inventory collect(Program p) throws Exception {
        if(p.getOptions(Program.PROGRAM_INFO).getString("Briareus Firmware Provenance v1",null)==null)
            return new Inventory("","",true,List.of(),List.of(),List.of());
        var provenance=FirmwareUefiTypes.provenance(p);
        var section=(Map<?,?>)provenance.get("section");
        var owner=(Map<?,?>)section.get("owner");
        String container=(String)provenance.get("container_sha256");
        String guid=(String)owner.get("ffs_guid");
        if(!(provenance.get("depex_sections") instanceof List<?> rows) || rows.size()>128)
            throw new IllegalArgumentException("Invalid DEPEX provenance");
        var expressions=new ArrayList<Map<?,?>>();
        var order=new TreeSet<String>();
        var push=new TreeSet<String>();
        boolean complete=true;
        int terms=0;
        for(Object value:rows) {
            if(!(value instanceof Map<?,?> row) || !owner.equals(row.get("owner")) ||
                !"dispatch_expression".equals(row.get("kind")) ||
                !(row.get("sha256") instanceof String sha) || !sha.matches("[0-9a-f]{64}"))
                throw new IllegalArgumentException("Invalid native DEPEX ownership");
            if(!"parsed".equals(row.get("depex_state"))) {complete=false;continue;}
            if(!(row.get("depex") instanceof Map<?,?> expression) ||
                    !(expression.get("instructions") instanceof List<?> instructions) || instructions.isEmpty())
                throw new IllegalArgumentException("Invalid parsed DEPEX provenance");
            String phase=String.valueOf(expression.get("phase"));
            String type=String.valueOf(row.get("section_type"));
            if(!("PEI".equals(phase)&&"PEI Dependency Section".equals(type) ||
                "DXE".equals(phase)&&"DXE Dependency Section".equals(type) ||
                "MM".equals(phase)&&"SMM Dependency Section".equals(type)))
                throw new IllegalArgumentException("DEPEX phase differs from native section type");
            for(Object instruction:instructions) {
                if(++terms>4096) throw new IllegalArgumentException("DEPEX evidence budget exceeded");
                if(!(instruction instanceof Map<?,?> insn)) throw new IllegalArgumentException("Invalid DEPEX instruction");
                String op=String.valueOf(insn.get("opcode"));
                if(List.of("PUSH","BEFORE","AFTER").contains(op)) {
                    String target=String.valueOf(insn.get("guid"));
                    if(!target.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))
                        throw new IllegalArgumentException("Invalid DEPEX GUID");
                    ("PUSH".equals(op)?push:order).add(target);
                }
            }
            // Keep the entire expression; flattening PUSH would lose NOT/OR.
            expressions.add(JsonHelper.mapOf("section_path",row.get("path"),"section_sha256",sha,"expression",expression));
        }
        return new Inventory(container,guid,complete,List.copyOf(expressions),List.copyOf(order),List.copyOf(push));
    }

    static Map<String,Object> describe(Program p) throws Exception {
        var inv=collect(p);
        return JsonHelper.mapOf("success",true,"program_identity",FirmwareGuidRelations.identity(p),
            "container_sha256",inv.container(),"ffs_guid",inv.fileGuid(),"complete",inv.complete(),
            "expressions",inv.expressions(),"order_guids",inv.orderGuids(),"push_guids",inv.pushGuids(),
            "kind","dispatch_expression","dispatch_satisfied",false,"resolved_calls",0);
    }

    static List<Map<String,Object>> ordering(Inventory source,Inventory target) {
        if(source.container().isEmpty() || !source.container().equals(target.container())) return List.of();
        var result=new ArrayList<Map<String,Object>>();
        for(var row:source.expressions()) {
            var expression=(Map<?,?>)row.get("expression");
            if(!"ordering".equals(expression.get("form"))) continue;
            var instruction=(Map<?,?>)((List<?>)expression.get("instructions")).getFirst();
            if(target.fileGuid().equals(instruction.get("guid"))) {
                result.add(JsonHelper.mapOf("kind","dispatch_ordering","expression",row,
                    "ordering",instruction.get("opcode"),"target_ffs_guid",target.fileGuid(),
                    "dispatch_satisfied",false,"resolved_call",false));
            }
        }
        return result;
    }

    static String predicateFamily(Map<?,?> expression) {
        if (!"predicate".equals(expression.get("form"))) return "";
        return switch (String.valueOf(expression.get("phase"))) {
            case "PEI" -> "ppi";
            case "DXE" -> "protocol";
            default -> "";
        };
    }

    static List<Map<String,Object>> producers(Inventory source,Inventory target,List<Map<String,Object>> observations) {
        if(source.container().isEmpty() || !source.container().equals(target.container())) return List.of();
        var result=new ArrayList<Map<String,Object>>();
        for(var row:source.expressions()) {
            var expression=(Map<?,?>)row.get("expression");
            String family=predicateFamily(expression);
            if(family.isEmpty()) continue;
            var guids=new TreeSet<String>();
            for(Object term:(List<?>)expression.get("instructions")) {
                var t=(Map<?,?>)term;
                if("PUSH".equals(t.get("opcode"))) guids.add((String)t.get("guid"));
            }
            for(var observation:observations) {
                if(!"producer".equals(observation.get("role")) || !family.equals(observation.get("family")) ||
                    !guids.contains(observation.get("guid"))) continue;
                if(result.size()>=256) throw new IllegalArgumentException("Dispatch candidate budget exceeded");
                result.add(JsonHelper.mapOf("kind","dispatch_requirement_candidate","expression",row,
                    "producer",observation,"guid",observation.get("guid"),"mandatory_dependency",false,
                    "dispatch_satisfied",false,"resolved_call",false));
            }
        }
        return result;
    }

    private FirmwareDispatchEvidence(){}
}
