import java.io.FileWriter;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;

/**
 * Export static direct-flow reachability from one hash-verified SPU image entry.
 * The driver supplies entry offset, image size, raw/ELF scope, and output path.
 * This script deliberately does not create functions or alter function bodies.
 */
public class SpuEntryCFG extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 4) {
            if (args.length != 5) {
                throw new IllegalArgumentException("expected output, entry_hex, image_size, raw_flag[, roots_file]");
            }
        }
        PrintWriter out = new PrintWriter(new FileWriter(args[0]));
        long entryOffset = Long.parseLong(args[1], 16);
        long imageSize = Long.parseLong(args[2]);
        boolean raw = Boolean.parseBoolean(args[3]);
        Address entry = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(entryOffset);
        ArrayDeque<Address> pending = new ArrayDeque<>();
        Set<Long> queued = new HashSet<>();
        Set<Long> visited = new HashSet<>();
        pending.add(entry);
        queued.add(entryOffset);
        if (args.length == 5) {
            try (BufferedReader roots = new BufferedReader(new FileReader(args[4]))) {
                String line;
                while ((line = roots.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty()) continue;
                    long rootOffset = Long.parseLong(line, 16);
                    Address root = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(rootOffset);
                    if (queued.add(rootOffset)) pending.addLast(root);
                }
            }
        }
        long edgeCount = 0;
        long indirectCount = 0;
        long missingInstructionCount = 0;
        long outOfScopeTargets = 0;
        final long maxInstructions = 1_000_000;

        while (!pending.isEmpty() && visited.size() < maxInstructions) {
            monitor.checkCancelled();
            Address at = pending.removeFirst();
            // ELF e_entry/branch targets are local-store virtual addresses,
            // not offsets into the container file. Bound ELF traversal by
            // mapped executable blocks below; only raw blobs use byte offsets.
            if (at.getOffset() < 0 || (raw && at.getOffset() >= imageSize)) {
                outOfScopeTargets++;
                out.printf("O\t%08x\timage_bounds%n", at.getOffset());
                continue;
            }
            MemoryBlock block = currentProgram.getMemory().getBlock(at);
            if (block == null || (!raw && !block.isExecute())) {
                outOfScopeTargets++;
                out.printf("O\t%08x\t%s%n", at.getOffset(), block == null ? "unmapped" : "nonexec");
                continue;
            }
            Instruction instruction = currentProgram.getListing().getInstructionAt(at);
            if (instruction == null) {
                disassemble(at);
                instruction = currentProgram.getListing().getInstructionAt(at);
            }
            if (instruction == null) {
                missingInstructionCount++;
                continue;
            }
            if (!visited.add(at.getOffset())) {
                continue;
            }
            String flowKind = instruction.getFlowType().isCall() ? "call" :
                (instruction.getFlowType().isJump() ? "branch" : "flow");
            out.printf("I\t%08x\t%d\t%s%n", at.getOffset(), instruction.getLength(), flowKind);

            Address[] flows = instruction.getFlows();
            if (flows.length == 0 && (instruction.getFlowType().isCall() || instruction.getFlowType().isJump())) {
                indirectCount++;
                String text = instruction.toString().replace('\t', ' ').replace('\n', ' ');
                out.printf("U\t%08x\t%s\t%s%n", at.getOffset(), flowKind, text);
            }
            for (Address target : flows) {
                edgeCount++;
                out.printf("E\t%08x\t%08x\t%s%n", at.getOffset(), target.getOffset(), flowKind);
                if (queued.add(target.getOffset())) {
                    pending.addLast(target);
                }
            }
            Address fallThrough = instruction.getFallThrough();
            if (fallThrough != null && queued.add(fallThrough.getOffset())) {
                pending.addLast(fallThrough);
            }
        }
        out.flush();
        out.close();
        println("visited=" + visited.size() + " edges=" + edgeCount +
            " indirect=" + indirectCount + " missing=" + missingInstructionCount +
            " out_of_scope=" + outOfScopeTargets + " capped=" + (visited.size() >= maxInstructions));
    }
}
