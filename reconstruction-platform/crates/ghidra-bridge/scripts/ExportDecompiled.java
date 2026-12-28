// Ghidra headless post-script: exports decompiler output as one structured JSON file per program.
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

public class ExportDecompiled extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("Usage: ExportDecompiled.java <output.json|output-directory> [function-timeout-seconds]");
            return;
        }

        Path destination = Path.of(args[0]).toAbsolutePath();
        boolean batchMode = !args[0].toLowerCase().endsWith(".json");
        int timeoutSeconds = args.length > 1 ? Integer.parseInt(args[1]) : 60;
        if (timeoutSeconds < 1 || timeoutSeconds > 86400) {
            throw new IllegalArgumentException("function timeout must be between 1 and 86400 seconds");
        }

        String sourcePath = currentProgram.getExecutablePath();
        if (sourcePath == null || sourcePath.isBlank()) {
            sourcePath = currentProgram.getName();
        }
        Path output = batchMode
            ? destination.resolve(safeName(currentProgram.getName()) + "-" + sha256(sourcePath).substring(0, 12) + ".json")
            : destination;
        Files.createDirectories(output.getParent());

        long started = System.nanoTime();
        DecompInterface decompiler = new DecompInterface();
        decompiler.setOptions(new DecompileOptions());
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Ghidra could not open the current program: " + decompiler.getLastMessage());
        }

        JsonObject root = new JsonObject();
        root.addProperty("schema_version", 1);
        root.addProperty("program_name", currentProgram.getName());
        root.addProperty("source_path", sourcePath);
        root.addProperty("language_id", currentProgram.getLanguageID().toString());
        root.addProperty("compiler_spec_id", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        JsonArray functions = new JsonArray();
        long failed = 0;
        FunctionIterator iterator = currentProgram.getFunctionManager().getFunctions(true);

        try {
            while (iterator.hasNext() && !monitor.isCancelled()) {
                Function function = iterator.next();
                monitor.setMessage("Decompiling " + function.getName());
                JsonObject item = new JsonObject();
                item.addProperty("name", function.getName());
                item.addProperty("entry_point", function.getEntryPoint().toString());
                item.addProperty("is_thunk", function.isThunk());

                try {
                    DecompileResults result = decompiler.decompileFunction(function, timeoutSeconds, monitor);
                    if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        item.addProperty("status", "completed");
                        item.addProperty("pseudocode", result.getDecompiledFunction().getC());
                    } else {
                        item.addProperty("status", "failed");
                        item.add("pseudocode", null);
                        item.addProperty("error", result == null ? "no decompiler result" : result.getErrorMessage());
                        failed++;
                    }
                } catch (Exception error) {
                    item.addProperty("status", "failed");
                    item.add("pseudocode", null);
                    item.addProperty("error", error.getClass().getSimpleName() + ": " + String.valueOf(error.getMessage()));
                    failed++;
                }
                functions.add(item);
            }
        } finally {
            decompiler.dispose();
        }

        root.add("functions", functions);
        root.addProperty("function_count", functions.size());
        root.addProperty("failed_functions", failed);
        root.addProperty("cancelled", monitor.isCancelled());
        root.addProperty("elapsed_ms", (System.nanoTime() - started) / 1_000_000L);
        root.addProperty("warning", "Decompiler output is approximate pseudocode, not original source code.");

        Gson gson = new GsonBuilder().disableHtmlEscaping().create();
        Files.writeString(output, gson.toJson(root), StandardCharsets.UTF_8);
        println("Exported " + functions.size() + " functions to " + output);
    }

    private String safeName(String value) {
        String safe = value.replaceAll("[^A-Za-z0-9._-]", "_");
        return safe.length() > 80 ? safe.substring(0, 80) : safe;
    }

    private String sha256(String value) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        StringBuilder result = new StringBuilder();
        for (byte item : digest) result.append(String.format("%02x", item & 0xff));
        return result.toString();
    }
}
