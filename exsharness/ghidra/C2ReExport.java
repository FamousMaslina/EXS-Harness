// Bounded exports from a hash-checked SPARC image.
//@category Olympus.C2
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import com.google.gson.*;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

public class C2ReExport extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        // out directory, payload SHA256, payload length, base, then VA entries.
        if (args.length < 5) throw new IllegalArgumentException("Missing export arguments");
        int length = Integer.parseInt(args[2]);
        long base = Long.decode(args[3]);
        if (!currentProgram.getLanguageID().toString().equals("sparc:BE:32:default") ||
                currentProgram.getMinAddress().getOffset() != base ||
                currentProgram.getMaxAddress().getOffset() != base + length - 1)
            throw new IllegalArgumentException("Wrong language or payload mapping");
        byte[] image = new byte[length];
        if (currentProgram.getMemory().getBytes(toAddr(base), image) != length)
            throw new IllegalStateException("Short image read");
        String digest = java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        if (!digest.equals(args[1])) throw new IllegalArgumentException("Project memory hash mismatch");
        Path out = Paths.get(args[0]);
        JsonObject report = new JsonObject();
        report.addProperty("payload_sha256", digest);
        report.addProperty("base", base);
        report.addProperty("language", currentProgram.getLanguageID().toString());
        report.addProperty("compiler_spec", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        JsonArray results = new JsonArray();
        boolean success = true;
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException(decompiler.getLastMessage());
            for (int i = 4; i < args.length; i++) {
                long va = Long.decode(args[i]);
                JsonObject item = new JsonObject();
                item.addProperty("entry", String.format("0x%x", va));
                if (!currentProgram.getMemory().contains(toAddr(va)) || (va & 3) != 0)
                    throw new IllegalArgumentException("Entry outside image or unaligned");
                disassemble(toAddr(va));
                Function fn = getFunctionAt(toAddr(va));
                if (fn == null) fn = createFunction(toAddr(va), null);
                if (fn == null) {
                    item.addProperty("success", false);
                    item.addProperty("error", "No function at requested entry");
                    success = false;
                } else {
                    String stem = String.format("%08x", va);
                    try (PrintWriter assembly = new PrintWriter(out.resolve(stem + ".asm").toFile(), "UTF-8")) {
                        InstructionIterator instructions = currentProgram.getListing().getInstructions(fn.getBody(), true);
                        while (instructions.hasNext()) {
                            Instruction instruction = instructions.next();
                            assembly.println(instruction.getAddress() + "  " +
                                java.util.HexFormat.of().formatHex(instruction.getBytes()) + "  " + instruction);
                        }
                    }
                    DecompileResults result = decompiler.decompileFunction(fn, 30, monitor);
                    boolean completed = result.decompileCompleted() && result.getDecompiledFunction() != null;
                    item.addProperty("success", completed);
                    item.addProperty("body", fn.getBody().toString());
                    String diagnostic = result.getErrorMessage();
                    item.addProperty("diagnostic", diagnostic);
                    if (completed) {
                        String code = result.getDecompiledFunction().getC();
                        item.addProperty("review_required", code.contains("WARNING:") ||
                            (diagnostic != null && !diagnostic.isEmpty()));
                        Files.writeString(out.resolve(stem + ".c"), code, StandardCharsets.UTF_8);
                    } else success = false;
                }
                results.add(item);
            }
        } finally { decompiler.dispose(); }
        report.add("functions", results);
        report.addProperty("success", success);
        // Written only after the complete request; Python also checks every entry.
        Files.writeString(out.resolve("export.json"), new GsonBuilder().setPrettyPrinting().create().toJson(report), StandardCharsets.UTF_8);
    }
}
