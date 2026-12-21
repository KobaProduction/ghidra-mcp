package com.xebyte.headless;

import com.xebyte.core.AnalysisService;
import com.xebyte.core.JsonHelper;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** Synthetic PEIM for the runtime image. Uses the shipped MCP and extension,
 * no JUnit, user projects, network listener or user scripts. */
public final class FirmwareAutoSmoke {
    static byte[] fixture(byte[] executable, int sectionType) {
        byte[] image = new byte[4096];
        Arrays.fill(image, (byte)0xff);
        Arrays.fill(image, 0, 72, (byte)0);
        ByteBuffer b = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        // FFS2 GUID and minimal FV header with valid checksum/block map.
        b.position(16); b.put(HexFormat.of().parseHex("78e58c8c3d8a1c4f9935896185c32dd3"));
        b.putLong(image.length).putInt(0x4856465f).putInt(0x00000800).putShort((short)72);
        b.putShort((short)0).putShort((short)0).put((byte)0).put((byte)2);
        b.putInt(1).putInt(image.length).putLong(0);
        int checksum=0; for(int i=0;i<72;i+=2) checksum+=Short.toUnsignedInt(b.getShort(i));
        b.putShort(50,(short)-checksum);
        // One PEIM FFS file with a TRUE/END PEI DEPEX and an executable section candidate.
        b.position(72); b.put(HexFormat.of().parseHex("78563412341234121234123456789abc"));
        b.putShort((short)0).put((byte)6).put((byte)0);
        int ffsSize = 36 + executable.length;
        b.put((byte)ffsSize).put((byte)(ffsSize >> 8)).put((byte)0).put((byte)7);
        b.put((byte)6).put((byte)0).put((byte)0).put((byte)0x1b).put((byte)6).put((byte)8);
        int sectionSize = executable.length + 4;
        b.position(104); b.put((byte)sectionSize).put((byte)(sectionSize >> 8)).put((byte)0).put((byte)sectionType);
        b.put(executable);
        return image;
    }

    static byte[] pe32Fixture() {
        byte[] bytes = new byte[1024];
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.put(0,(byte)'M').put(1,(byte)'Z').putInt(0x3c,0x80);
        b.position(0x80); b.putInt(0x4550).putShort((short)0x14c).putShort((short)1);
        b.putInt(0).putInt(0).putInt(0).putShort((short)0xe0).putShort((short)0x102);
        int o=b.position();
        b.putShort(o,(short)0x10b).putInt(o+4,0x200).putInt(o+16,0x1000).putInt(o+20,0x1000);
        b.putInt(o+24,0x2000).putInt(o+28,0x400000).putInt(o+32,0x1000).putInt(o+36,0x200);
        b.putShort(o+40,(short)6).putShort(o+48,(short)1).putInt(o+56,0x2000).putInt(o+60,0x200);
        b.putShort(o+68,(short)11).putInt(o+72,0x100000).putInt(o+76,0x1000);
        b.putInt(o+80,0x100000).putInt(o+84,0x1000).putInt(o+92,16);
        b.position(o+0xe0); b.put(new byte[]{'.','t','e','x','t',0,0,0});
        b.putInt(1).putInt(0x1000).putInt(0x200).putInt(0x200).putInt(0).putInt(0);
        b.putShort((short)0).putShort((short)0).putInt(0x60000020);
        b.put(0x200,(byte)0xc3);
        return bytes;
    }

    private static void require(boolean valid,String message) {
        if (!valid) throw new AssertionError(message);
    }

    // Exercise the same child parser as EFI/Tiano without requiring a compressor.
    // RAW is deliberately unaligned. The PE can follow it or precede it.
    static void checkSectionStream(Path root, boolean rawFirst) throws Exception {
        byte[] pe = pe32Fixture();
        int rawSize = 5;
        int peSize = 4 + pe.length;
        int streamSize = peSize + (rawFirst ? 8 : rawSize);
        var body = ByteBuffer.allocate(5 + streamSize).order(ByteOrder.LITTLE_ENDIAN);
        body.putInt(streamSize).put((byte)0);
        if (rawFirst) body.putInt(0x19000000 | rawSize).putInt(0x55);
        body.putInt(0x10000000 | peSize).put(pe);
        if (!rawFirst) body.putInt(0x19000000 | rawSize).put((byte)0x55);
        byte[] image = fixture(body.array(), 1);
        Path file = Files.write(root.resolve("test-children-" + rawFirst + ".fv"), image);
        var digest = MessageDigest.getInstance("SHA-256");
        String sha = HexFormat.of().formatHex(digest.digest(image));
        var snapshot = FirmwareContainerInventory.prepare(file.toFile(), sha);
        String expected = HexFormat.of().formatHex(digest.digest(pe));
        var sections = (List<?>) snapshot.inventory().get("sections");
        require(sections.stream().map(s -> (Map<?, ?>)s)
                .filter(row -> expected.equals(row.get("sha256"))
                        && "PE32 Image Section".equals(row.get("section_type"))
                        && "native_executable_section_candidate".equals(row.get("kind"))).count() == 1,
                "Missing or duplicate PE in encapsulated section stream");
    }

    private static void check(Path root) throws Exception {
        checkSectionStream(root, true);
        checkSectionStream(root, false);
        byte[] pe=pe32Fixture();
        var b=ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x180,0x200);
        // Same known GUID at a data target, a real call target and an unreferenced location.
        byte[] id=HexFormat.of().parseHex("90c3098e301b5e41af5cd42ab0160f8c");
        b.position(0x200);
        for (int offset:new int[]{0x80,0xc0}) b.put((byte)0x68).putInt(0x401000+offset).put((byte)0x58);
        b.put((byte)0xe8).putInt(0x2c0-b.position()-4).put((byte)0xc3);
        for(int offset:new int[]{0x280,0x2c0,0x2e0}) b.position(offset).put(id);
        byte[] image=fixture(pe,0x10);
        File file=root.resolve("test-automatic.fv").toFile();
        Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var snapshot=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)snapshot.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        require(owner.createProject(root.toString(),"test-automatic"),"Cannot create synthetic project");
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),snapshot);
            String path=(String)imported.get("path");
            var p=owner.openProgramFromProject(path);
            var service=new AnalysisService(owner,new DirectThreadingStrategy(),null);
            var response=JsonHelper.parseJson(service.runAnalysis(p.getName()).toJson());
            require(response.get("firmware") instanceof Map,response.toString());
            var firmware=(Map<?,?>)response.get("firmware");
            var guids=(Map<?,?>)firmware.get("guids");
            require(guids!=null && ((Number)guids.get("typed_count")).intValue()==1 &&
                ((Number)guids.get("blocked_count")).intValue()==1,firmware.toString());
            require(firmware.containsKey("tables") && Boolean.FALSE.equals(firmware.get("complete")),"Missing partial status");
            var entry=p.getImageBase().add(0x1000);
            var extra=(Map<?,?>)guids.get("unreferenced_guids");
            require(((List<?>)extra.get("samples")).stream().anyMatch(x->
                entry.add(0xe0).toString().equals(((Map<?,?>)x).get("address"))),"Missing read-only GUID");
            p.getDomainFile().save(TaskMonitor.DUMMY);
            require(owner.closeProgram(p),"Close failed");
            var saved=owner.openProgramFromProject(path);
            require(saved.getFunctionManager().getFunctionAt(entry).getSignature().getPrototypeString()
                .contains("EFI_PEI_SERVICES"),"Wrong PEIM signature");
            require("EFI_GUID".equals(saved.getListing().getDefinedDataAt(entry.add(0x80)).getDataType().getName()),
                "Missing referenced GUID");
            require(saved.getListing().getInstructionAt(entry.add(0xc0))!=null,"Overwrote executable code");
            require(saved.getListing().getDefinedDataAt(entry.add(0xe0))==null,"Modified unreferenced storage");
            var again=JsonHelper.parseJson(service.runAnalysis(saved.getName()).toJson());
            require(Boolean.TRUE.equals(again.get("success")) && !again.containsKey("firmware"),"Repeated initial pass");
        } finally { owner.closeProject(); }
    }

    public static void main(String[] args) throws Exception {
        var config=new HeadlessGhidraApplicationConfiguration();
        config.setInitializeLogging(false);
        Application.initializeApplication(new GhidraApplicationLayout(new File(System.getenv("GHIDRA_HOME"))),config);
        var server=new GhidraMCPHeadlessServer();
        try {
            server.initializeSystemAnalyzerBundles();
            check(Path.of(args[0]).toAbsolutePath());
        } finally { server.stop(); }
        System.out.println("FIRMWARE_AUTO_SMOKE_PASS");
        System.exit(0);
    }
}
