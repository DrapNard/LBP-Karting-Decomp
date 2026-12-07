// Private interval export for targeted PPU byte sweeps.
// Invoke only through ghidra_coverage_ranges.py with -readOnly -noanalysis.
// This exports address ranges and direct flow destinations, never bytes or mnemonics.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.TreeSet;

public class ExportCoverageIntervals extends GhidraScript {
    private static class OrphanFlowEdge implements Comparable<OrphanFlowEdge> {
        final long source;
        final long target;
        final long sourceFunction;
        final String kind;
        final String sourceOwnership;

        OrphanFlowEdge(long source, long target, long sourceFunction, String kind, String sourceOwnership) {
            this.source = source;
            this.target = target;
            this.sourceFunction = sourceFunction;
            this.kind = kind;
            this.sourceOwnership = sourceOwnership;
        }

        @Override
        public int compareTo(OrphanFlowEdge other) {
            int order = Long.compareUnsigned(source, other.source);
            if (order != 0) return order;
            order = Long.compareUnsigned(target, other.target);
            if (order != 0) return order;
            return kind.compareTo(other.kind);
        }
    }

    private static String hex(Address address) {
        return "0x" + Long.toUnsignedString(address.getOffset(), 16).toUpperCase();
    }

    private static String rangesJson(AddressSetView set) {
        StringBuilder out = new StringBuilder("[");
        AddressRangeIterator iter = set.getAddressRanges(true);
        boolean first = true;
        while (iter.hasNext()) {
            AddressRange range = iter.next();
            if (!first) out.append(',');
            first = false;
            out.append("{\"start\":\"").append(hex(range.getMinAddress()))
               .append("\",\"end\":\"").append(hex(range.getMaxAddress())).append("\"}");
        }
        return out.append(']').toString();
    }

    private static String targetsJson(TreeSet<Long> targets) {
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        for (Long target : targets) {
            if (!first) out.append(',');
            first = false;
            out.append('\"').append("0x").append(Long.toUnsignedString(target, 16).toUpperCase()).append('\"');
        }
        return out.append(']').toString();
    }

    private static String orphanEdgesJson(TreeSet<OrphanFlowEdge> edges) {
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        for (OrphanFlowEdge edge : edges) {
            if (!first) out.append(',');
            first = false;
            out.append("{\"source\":\"").append("0x")
               .append(Long.toUnsignedString(edge.source, 16).toUpperCase())
               .append("\",\"source_ownership\":\"").append(edge.sourceOwnership)
               .append("\",\"source_function\":");
            if (edge.sourceFunction < 0) out.append("null");
            else out.append('\"').append("0x")
                    .append(Long.toUnsignedString(edge.sourceFunction, 16).toUpperCase()).append('\"');
            out.append(",\"target\":\"").append("0x")
               .append(Long.toUnsignedString(edge.target, 16).toUpperCase())
               .append("\",\"kind\":\"").append(edge.kind).append("\"}");
        }
        return out.append(']').toString();
    }

    private void addCodeUnit(AddressSet destination, CodeUnit unit, AddressSet executable) {
        destination.add(new AddressSet(unit.getMinAddress(), unit.getMaxAddress()).intersect(executable));
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 || !args[1].matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("expected output path and source ELF SHA-256");
        }
        Path output = Paths.get(args[0]);
        String elfSha256 = args[1];

        AddressSet executable = new AddressSet();
        int executableBlocks = 0;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (block.isExecute() && block.isInitialized()) {
                executable.addRange(block.getStart(), block.getEnd());
                executableBlocks++;
            }
        }

        AddressSet instructions = new AddressSet();
        long instructionCount = 0;
        TreeSet<Long> calls = new TreeSet<>();
        TreeSet<Long> branches = new TreeSet<>();
        for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
            MemoryBlock block = currentProgram.getMemory().getBlock(instruction.getMinAddress());
            if (block == null || !block.isExecute() || !block.isInitialized()) continue;
            addCodeUnit(instructions, instruction, executable);
            instructionCount++;
            FlowType flow = instruction.getFlowType();
            if (!flow.isCall() && !flow.isJump()) continue;
            for (Address target : instruction.getFlows()) {
                if (target == null) continue;
                if (flow.isCall()) calls.add(target.getOffset());
                else branches.add(target.getOffset());
            }
        }

        AddressSet definedData = new AddressSet();
        long definedDataUnits = 0;
        for (Data data : currentProgram.getListing().getDefinedData(true)) {
            MemoryBlock block = currentProgram.getMemory().getBlock(data.getMinAddress());
            if (block == null || !block.isExecute() || !block.isInitialized()) continue;
            addCodeUnit(definedData, data, executable);
            definedDataUnits++;
        }

        AddressSet functions = new AddressSet();
        long functionCount = 0;
        FunctionIterator functionIterator = currentProgram.getFunctionManager().getFunctions(true);
        while (functionIterator.hasNext()) {
            Function function = functionIterator.next();
            functionCount++;
            functions.add(function.getBody().intersect(executable));
        }

        // Export only direct flow edges that land on a decoded instruction
        // outside every function body. Retain the source and ownership class
        // so a follow-up audit can assess evidence without treating a target
        // address as a function boundary. No analysis or project mutation is
        // performed by this pass.
        TreeSet<OrphanFlowEdge> orphanFlowEdges = new TreeSet<>();
        FunctionManager functionManager = currentProgram.getFunctionManager();
        for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
            Address source = instruction.getMinAddress();
            MemoryBlock block = currentProgram.getMemory().getBlock(source);
            if (block == null || !block.isExecute() || !block.isInitialized()) continue;
            Function owner = functionManager.getFunctionContaining(source);
            String ownership = "unknown";
            long ownerEntry = -1;
            if (owner != null) {
                ownerEntry = owner.getEntryPoint().getOffset();
                ownership = owner.getEntryPoint().equals(source) ? "function_entry" : "function_body";
            }
            FlowType flow = instruction.getFlowType();
            if (!flow.isCall() && !flow.isJump()) continue;
            String kind = flow.isCall() ? "call" : "branch";
            for (Address target : instruction.getFlows()) {
                if (target == null || currentProgram.getListing().getInstructionAt(target) == null) continue;
                if (functions.contains(target) || !instructions.contains(target)) continue;
                orphanFlowEdges.add(new OrphanFlowEdge(source.getOffset(), target.getOffset(),
                                                        ownerEntry, kind, ownership));
            }
        }

        AddressSet unclassified = new AddressSet(executable);
        unclassified.delete(instructions);
        unclassified.delete(definedData);
        AddressSet dataOnly = new AddressSet(definedData);
        dataOnly.delete(instructions);

        String json = "{\n" +
            "  \"schema\": 1,\n" +
            "  \"mode\": \"existing_project_read_only_no_analysis\",\n" +
            "  \"elf_sha256\": \"" + elfSha256 + "\",\n" +
            "  \"language\": \"" + currentProgram.getLanguage().getLanguageID() + "\",\n" +
            "  \"totals\": {\"executable_bytes\": " + executable.getNumAddresses() +
                ", \"instruction_bytes\": " + instructions.getNumAddresses() +
                ", \"defined_data_bytes\": " + dataOnly.getNumAddresses() +
                ", \"unclassified_bytes\": " + unclassified.getNumAddresses() +
                ", \"function_range_union_bytes\": " + functions.getNumAddresses() +
                ", \"instruction_count\": " + instructionCount +
                ", \"defined_data_unit_count\": " + definedDataUnits +
                ", \"function_count\": " + functionCount +
                ", \"executable_block_count\": " + executableBlocks +
                ", \"orphan_flow_edge_count\": " + orphanFlowEdges.size() + "},\n" +
            "  \"ranges\": {\"memory_executable\": " + rangesJson(executable) +
                ", \"instructions\": " + rangesJson(instructions) +
                ", \"defined_data\": " + rangesJson(definedData) +
                ", \"unclassified\": " + rangesJson(unclassified) +
                ", \"function_bodies\": " + rangesJson(functions) + "},\n" +
            "  \"direct_targets\": {\"calls\": " + targetsJson(calls) +
                ", \"branches\": " + targetsJson(branches) + "},\n" +
            "  \"orphan_flow_edges\": " + orphanEdgesJson(orphanFlowEdges) + ",\n" +
            "  \"limitations\": [\"Saved Ghidra listing facts only; no fresh analysis was run.\", " +
                "\"Unclassified ranges can be code, padding, embedded data, or undecoded instructions.\", " +
                "\"Flow targets are destination references, not proof of function boundaries.\", " +
                "\"The report is private and may contain game-derived addresses.\"]\n" +
            "}\n";
        Files.createDirectories(output.getParent());
        Files.write(output, json.getBytes(StandardCharsets.UTF_8));
        println("[ghidra-coverage-ranges] private interval report written: " + output);
    }
}
