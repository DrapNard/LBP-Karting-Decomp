// Ghidra Headless script to batch-decompile a list of PPU function addresses to JSON.
// @category LBPKRecomp
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;

public class DecompileModuleFunctions extends GhidraScript {

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"':  sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: DecompileModuleFunctions.java <addr_list.txt> <out.jsonl>");
        }
        List<String> addrs = Files.readAllLines(Paths.get(args[0]), StandardCharsets.UTF_8);
        String outPath = args[1];

        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        if (!decomp.openProgram(currentProgram)) {
            throw new RuntimeException("Failed to open program in DecompInterface");
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outPath, StandardCharsets.UTF_8))) {
            for (String raw : addrs) {
                String line = raw.trim();
                if (line.isEmpty()) continue;
                Address addr = toAddr(line);
                Function fn = fm.getFunctionAt(addr);
                if (fn == null) {
                    fn = fm.getFunctionContaining(addr);
                }
                if (fn == null) {
                    writer.write("{\"address\":\"" + escapeJson(line) + "\",\"status\":\"no_function\"}\n");
                    continue;
                }
                DecompileResults res = decomp.decompileFunction(fn, 20, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    String sig = res.getDecompiledFunction().getSignature();
                    String code = res.getDecompiledFunction().getC();
                    writer.write("{\"address\":\"" + escapeJson(line)
                            + "\",\"status\":\"ok\",\"name\":\"" + escapeJson(fn.getName())
                            + "\",\"signature\":\"" + escapeJson(sig)
                            + "\",\"c_code\":\"" + escapeJson(code) + "\"}\n");
                } else {
                    String err = (res != null) ? res.getErrorMessage() : "unknown";
                    writer.write("{\"address\":\"" + escapeJson(line)
                            + "\",\"status\":\"error\",\"error\":\"" + escapeJson(err) + "\"}\n");
                }
            }
        } finally {
            decomp.dispose();
        }
    }
}
