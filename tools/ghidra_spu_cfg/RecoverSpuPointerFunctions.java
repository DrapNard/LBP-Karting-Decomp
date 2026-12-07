import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;

/** Recover isolated function bodies from validated ELF constructor/destructor roots. */
public class RecoverSpuPointerFunctions extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("expected output_tsv, roots_file");
        List<Long> roots = new ArrayList<>();
        try (BufferedReader in = new BufferedReader(new FileReader(args[1]))) {
            String line;
            while ((line = in.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) roots.add(Long.parseUnsignedLong(line, 16));
            }
        }
        long recovered = 0, rejected = 0;
        try (PrintWriter out = new PrintWriter(new FileWriter(args[0]))) {
            for (long offset : roots) {
                monitor.checkCancelled();
                Address entry = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
                MemoryBlock block = currentProgram.getMemory().getBlock(entry);
                if ((offset & 3) != 0 || block == null || !block.isExecute()) {
                    out.printf("X\t%08x\tinvalid_or_nonexec%n", offset);
                    rejected++;
                    continue;
                }
                Function function = currentProgram.getFunctionManager().getFunctionAt(entry);
                if (function == null) {
                    if (currentProgram.getListing().getInstructionAt(entry) == null) disassemble(entry);
                    try {
                        function = createFunction(entry, null);
                    } catch (Exception ex) {
                        out.printf("X\t%08x\tcreate_failed:%s%n", offset,
                            ex.getClass().getSimpleName());
                    }
                }
                if (function == null) function = currentProgram.getFunctionManager().getFunctionAt(entry);
                if (function == null || function.getEntryPoint().getOffset() != offset) {
                    out.printf("X\t%08x\tno_exact_function%n", offset);
                    rejected++;
                    continue;
                }
                AddressSetView body = function.getBody();
                Address min = body.getMinAddress(), max = body.getMaxAddress();
                if (min == null || max == null) {
                    out.printf("X\t%08x\tempty_body%n", offset);
                    rejected++;
                    continue;
                }
                out.printf("F\t%08x\t%08x\t%08x\t%d\t%s%n", offset,
                    min.getOffset(), max.getOffset(), body.getNumAddresses(),
                    function.getName().replace('\t', '_').replace('\n', '_'));
                for (AddressRange range : body.getAddressRanges()) {
                    out.printf("R\t%08x\t%08x\t%08x%n", offset,
                        range.getMinAddress().getOffset(), range.getMaxAddress().getOffset() + 1);
                }
                recovered++;
            }
        }
        println("roots=" + roots.size() + " recovered=" + recovered + " rejected=" + rejected);
    }
}
