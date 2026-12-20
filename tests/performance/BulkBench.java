package com.xebyte.core;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.*;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.listing.Program;
import java.io.File;
import java.util.*;

public class BulkBench {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(), new HeadlessGhidraApplicationConfiguration());
        var project = GhidraProject.createProject(args[0], "bench"+System.nanoTime(), false);
        try {
            var p = project.importProgram(new File(args[1]));
            GhidraProject.analyze(p);
            check(p);
        } finally { project.close(); }
        System.exit(0);
    }
    static void check(Program p) throws Exception {
        if (BulkDecompiler.width("auto",36)!=20 || BulkDecompiler.width("10",36)!=10
                || BulkDecompiler.width("10",3)!=3 || BulkDecompiler.width(null,1)!=1
                || BulkDecompiler.width("0",8)!=8 || BulkDecompiler.width("bad",8)!=8)
            throw new AssertionError("compute pool limits");
        System.out.println("COMPUTE width="+BulkDecompiler.WIDTH);
        var svc = new FunctionService(new ProgramProvider() {
            public Program getCurrentProgram(){return p;}
            public Program getProgram(String n){return p;}
            public Program[] getAllOpenPrograms(){return new Program[]{p};}
            public void setCurrentProgram(Program v){}
        }, null);
        var refs = new ArrayList<String>();
        for (var f:p.getFunctionManager().getFunctions(true)) {
            if(f.getName().startsWith("bench_")) refs.add(f.getEntryPoint().toString());
        }
        if(refs.size()!=100) throw new AssertionError(refs.size());
        var scanner = new AnnotationScanner(svc);
        var endpoint = scanner.getEndpoints().stream()
                .filter(e -> "/decompile_function".equals(e.path())).findFirst().orElseThrow();
        if (!scanner.generateSchema().contains("\"structured\"")) throw new AssertionError("schema");
        if ("1".equals(System.getenv("CONTRACT_ONLY"))) {
            checkContract(endpoint.handler(), refs);
            return;
        }
        svc.decompileFunctionByAddress(refs.get(0));
        Map<String,Object> baseline = new LinkedHashMap<>();
        for(int width:new int[]{0,1,2,4,8,10,20,20,10,8,4,2,1,0}) {
            long start = System.nanoTime();
            Map<String,Object> results = new LinkedHashMap<>();
            if(width==0) {
                for(var ref:refs) results.put(ref, ((Response.Ok)svc.decompileFunctionByAddress(ref)).data());
            } else {
                for(int i=0;i<refs.size();i+=20) results.putAll(BulkDecompiler.run(p,String.join(",",refs.subList(i,i+20)),60,width,true));
            }
            if(baseline.isEmpty()) baseline.putAll(results);
            if(!baseline.equals(results) || !new ArrayList<>(results.keySet()).equals(refs)) throw new AssertionError("mismatch");
            System.out.printf("MEASURE width=%d ms=%.1f identical=%d%n",Math.min(width,BulkDecompiler.WIDTH),(System.nanoTime()-start)/1e6,results.size());
        }
        for (int i=0;i<100;i+=20) {
            var group=refs.subList(i,i+20);
            var structured=(Map<?,?>)((Response.Ok)svc.decompileFunctionByAddress("",String.join(",",group),"",60,true)).data();
            if(!new ArrayList<>(structured.keySet()).equals(group)) throw new AssertionError("order");
            for(var ref:group) if(!baseline.get(ref).equals(structured.get(ref))) throw new AssertionError(ref);
        }
        var mixed=(Map<?,?>)((Response.Ok)svc.decompileFunctionByAddress("",refs.get(0)+",missing_symbol,"+refs.get(1),"",60)).data();
        if(!(svc.decompileFunctionByAddress("",refs.get(0),"",0,true) instanceof Response.Err)) throw new AssertionError("timeout");
        if(!mixed.get("missing_symbol").equals("Error: Function not found") || !mixed.get(refs.get(1)).equals(((Map<?,?>)baseline.get(refs.get(1))).get("decompiled"))) throw new AssertionError();
        System.out.println("MIXED PASS");
    }

    static void checkContract(EndpointDef.EndpointHandler handler, List<String> refs) throws Exception {
        var group = refs.subList(0,20);
        var expected = new LinkedHashMap<String,Object>();
        for (var ref : group) {
            var response = handler.handle(Map.of("address", ref), Map.of());
            expected.put(ref, ((Response.Ok)response).data());
        }
        var query = Map.of("functions", String.join(",", group), "structured", "true");
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(3)) {
            var tasks = new ArrayList<java.util.concurrent.Future<Response>>();
            for (int i=0; i<3; i++) tasks.add(pool.submit(() -> handler.handle(query, Map.of())));
            for (var task : tasks) {
                var response = (Response.Ok)task.get();
                if (!expected.equals(response.data()) || response.toJson().isEmpty())
                    throw new AssertionError("concurrent batch");
            }
        }
        var legacy = (Response.Ok)handler.handle(Map.of("functions", group.get(0)), Map.of());
        if (!(((Map<?,?>)legacy.data()).get(group.get(0)) instanceof String)) throw new AssertionError("legacy");
        System.out.println("CONTRACT PASS: schema, 3 concurrent batches of 20, legacy text");
    }
}
