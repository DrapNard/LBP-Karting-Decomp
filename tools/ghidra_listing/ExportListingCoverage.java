// Aggregate-only coverage export from an existing Ghidra program.
// Invoke through ghidra_listing_coverage.py with -readOnly -noanalysis.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class ExportListingCoverage extends GhidraScript {
    private long size(AddressSetView set) {
        return set.getNumAddresses();
    }

    private AddressSet clipped(AddressSetView source, AddressSetView bounds) {
        return new AddressSet(source).intersect(bounds);
    }

    private void addCodeUnit(AddressSet destination, CodeUnit unit, AddressSet executable) {
        AddressSet range = new AddressSet(unit.getMinAddress(), unit.getMaxAddress());
        destination.add(range.intersect(executable));
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("expected output path and source ELF SHA-256");
        }
        Path output = Paths.get(args[0]);
        String elfSha256 = args[1];
        if (!elfSha256.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("invalid source ELF SHA-256");
        }

        AddressSet executable = new AddressSet();
        int executableBlockCount = 0;
        long executableByteCount = 0;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (block.isExecute() && block.isInitialized()) {
                executable.addRange(block.getStart(), block.getEnd());
                executableByteCount += block.getSize();
                executableBlockCount++;
            }
        }

        AddressSet instructions = new AddressSet();
        long instructionCount = 0;
        for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
            MemoryBlock block = currentProgram.getMemory().getBlock(instruction.getMinAddress());
            if (block != null && block.isExecute() && block.isInitialized()) {
                addCodeUnit(instructions, instruction, executable);
                instructionCount++;
            }
        }

        AddressSet definedData = new AddressSet();
        long definedDataUnitCount = 0;
        for (Data data : currentProgram.getListing().getDefinedData(true)) {
            MemoryBlock block = currentProgram.getMemory().getBlock(data.getMinAddress());
            if (block != null && block.isExecute() && block.isInitialized()) {
                addCodeUnit(definedData, data, executable);
                definedDataUnitCount++;
            }
        }

        FunctionIterator functionIterator = currentProgram.getFunctionManager().getFunctions(true);
        long functionCount = 0;
        long functionsWithExecutableBytes = 0;
        AddressSet functionBodies = new AddressSet();
        while (functionIterator.hasNext()) {
            Function function = functionIterator.next();
            functionCount++;
            AddressSet body = clipped(function.getBody(), executable);
            if (!body.isEmpty()) {
                functionsWithExecutableBytes++;
                functionBodies.add(body);
            }
        }

        AddressSet dataOnly = new AddressSet(definedData);
        dataOnly.delete(instructions);
        AddressSet classified = new AddressSet(instructions);
        classified.add(dataOnly);
        AddressSet unclassified = new AddressSet(executable);
        unclassified.delete(classified);

        AddressSet instructionInsideFunctions = new AddressSet(instructions);
        instructionInsideFunctions = instructionInsideFunctions.intersect(functionBodies);
        AddressSet instructionOutsideFunctions = new AddressSet(instructions);
        instructionOutsideFunctions.delete(functionBodies);
        AddressSet functionBytesWithoutInstruction = new AddressSet(functionBodies);
        functionBytesWithoutInstruction.delete(instructions);

        String language = currentProgram.getLanguage().getLanguageID().toString();
        String json = "{\n" +
            "  \"schema\": 1,\n" +
            "  \"mode\": \"existing_project_read_only_no_analysis\",\n" +
            "  \"elf_sha256\": \"" + elfSha256 + "\",\n" +
            "  \"language\": \"" + language + "\",\n" +
            "  \"totals\": {\n" +
            "    \"executable_block_count\": " + executableBlockCount + ",\n" +
            "    \"executable_bytes\": " + executableByteCount + ",\n" +
            "    \"instruction_count\": " + instructionCount + ",\n" +
            "    \"instruction_bytes\": " + size(instructions) + ",\n" +
            "    \"defined_data_unit_count\": " + definedDataUnitCount + ",\n" +
            "    \"defined_data_bytes\": " + size(dataOnly) + ",\n" +
            "    \"unclassified_bytes\": " + size(unclassified) + ",\n" +
            "    \"function_count\": " + functionCount + ",\n" +
            "    \"functions_with_executable_bytes\": " + functionsWithExecutableBytes + ",\n" +
            "    \"function_range_union_bytes\": " + size(functionBodies) + ",\n" +
            "    \"instruction_bytes_inside_functions\": " + size(instructionInsideFunctions) + ",\n" +
            "    \"instruction_bytes_outside_functions\": " + size(instructionOutsideFunctions) + ",\n" +
            "    \"function_bytes_without_instruction\": " + size(functionBytesWithoutInstruction) + "\n" +
            "  },\n" +
            "  \"limitations\": [\n" +
            "    \"Listing classifications reflect the saved Ghidra database, not a fresh correctness proof.\",\n" +
            "    \"Unclassified executable bytes may be code, padding, embedded data, or undecoded instructions.\",\n" +
            "    \"Function bodies can be incomplete, merged, or overlapping; totals are address-set unions.\",\n" +
            "    \"No address, opcode, disassembly, symbol, or decompiler text is exported.\"\n" +
            "  ]\n" +
            "}\n";
        Files.createDirectories(output.getParent());
        Files.write(output, json.getBytes(StandardCharsets.UTF_8));
        println("[ghidra-listing] aggregate report written: " + output);
    }
}
