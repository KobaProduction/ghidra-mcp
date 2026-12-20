// Run with the JDK 21 source launcher. The selected Ghidra installation owns BSim.
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

public final class BuildReferenceIndex {
    private final Path support;
    private final Path scratch;
    private final String url;
    private final String passwordVariable;
    private final boolean windows = File.separatorChar == '\\';

    BuildReferenceIndex(Path home, Path scratch, String url, String passwordVariable) {
        this.support = home.resolve("support");
        this.scratch = scratch;
        this.url = url;
        this.passwordVariable = passwordVariable;
    }

    private String run(String program, String... args) throws Exception {
        Path executable = support.resolve(program + (windows ? ".bat" : ""));
        if (!Files.isRegularFile(executable)) throw new FileNotFoundException(executable.toString());
        var cmd = new ArrayList<String>();
        cmd.add(executable.toString());
        cmd.addAll(List.of(args));
        var process = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        try (OutputStream stdin = process.getOutputStream()) {
            String password = System.getenv(passwordVariable);
            if ("bsim".equals(program) && password != null && url.startsWith("postgresql:"))
                stdin.write((password + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        String text = new String(process.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
        if (process.waitFor() != 0 || text.contains("ERROR REPORT") || text.contains("ERROR Abort"))
            throw new IOException(program + " failed. Check the Ghidra application log.");
        return text;
    }

    private String list() throws Exception {
        return run("bsim", "listexes", url, "--includelibs");
    }

    private void index(Path binary, boolean force) throws Exception {
        if (!Files.isRegularFile(binary)) throw new FileNotFoundException(binary.toString());
        // BSim's existing executable identifier, used only for catalog lookups.
        var id = MessageDigest.getInstance("MD5");
        try (var stream = new DigestInputStream(Files.newInputStream(binary),id)) {
            stream.transferTo(OutputStream.nullOutputStream());
        }
        String digest = HexFormat.of().formatHex(id.digest());
        if (!force && list().contains(digest)) {
            System.out.println("Already indexed " + binary.getFileName());
            return;
        }
        String name = "test-reference-" + UUID.randomUUID();
        String imported = run("analyzeHeadless", scratch.toString(), name, "-import", binary.toString());
        if (!imported.contains("Import succeeded")) throw new IOException("Import not confirmed");
        String path = scratch.resolve(name).toString().replace('\\','/');
        run("bsim", "generatesigs", "ghidra:" + (path.startsWith("/") ? "" : "/") + path, "--bsim", url);
        if (!list().contains(digest)) throw new IOException("BSim did not confirm the executable");
        System.out.println("Indexed " + binary.getFileName());
    }

    public static void main(String[] args) throws Exception {
        var binaries = new ArrayList<Path>();
        var options = new HashMap<String,String>();
        boolean force = false, list = false;
        for (int i=0; i<args.length; i++) {
            switch (args[i]) {
                case "--list" -> list = true;
                case "--force" -> force = true;
                case "--add" -> binaries.add(Path.of(args[++i]).toRealPath());
                case "--index", "--ghidra-home", "--project-dir", "--name", "--password-env" ->
                    options.put(args[i],args[++i]);
                default -> throw new IllegalArgumentException("Unknown option " + args[i]);
            }
        }
        if (!options.containsKey("--index") || (!list && binaries.isEmpty()))
            throw new IllegalArgumentException("--index PATH (--add FILE ... | --list)");
        Path home = Path.of(Objects.requireNonNull(options.getOrDefault("--ghidra-home",
                System.getenv("GHIDRA_INSTALL_DIR")), "Set GHIDRA_INSTALL_DIR")).toRealPath();
        String index = options.get("--index");
        boolean remote = index.startsWith("postgresql://") || index.startsWith("https://");
        if (remote && index.matches(".*://[^/]*:[^/]*@.*"))
            throw new IllegalArgumentException("Do not include credentials in a URL");
        String url = remote ? index : Path.of(index).toAbsolutePath().toUri().toString().replaceFirst("^file:///","file:/");
        boolean temporary = !options.containsKey("--project-dir");
        Path root = temporary ? Files.createTempDirectory("test-bsim-")
                : Files.createDirectories(Path.of(options.get("--project-dir")).toAbsolutePath());
        try {
            var builder = new BuildReferenceIndex(home,root,url,options.getOrDefault("--password-env","BSIM_PASSWORD"));
            if (list) { System.out.print(builder.list()); return; }
            if (!remote && Files.notExists(Path.of(index + ".mv.db"))) {
                Files.createDirectories(Path.of(index).toAbsolutePath().getParent());
                builder.run("bsim","createdatabase",url,"medium_32","--name",
                        options.getOrDefault("--name","bsim_reference_index"));
                if (!Files.isRegularFile(Path.of(index + ".mv.db"))) throw new IOException("Index creation failed");
            }
            for (Path binary : binaries) builder.index(binary,force);
        } finally {
            if (temporary) {
                try (var paths = Files.walk(root)) {
                    for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
                }
            }
        }
    }
}
