// Disable Ghidra's address-table pass for binaries where its whole-memory
// range subtraction can exhaust the Java heap (notably GTA IV's PE image).
// This runs as a preScript, before automatic analysis starts.

import ghidra.app.script.GhidraScript;

public class DisableAddressTableAnalyzer extends GhidraScript {
    @Override
    protected void run() throws Exception {
        setAnalysisOption(currentProgram, "Create Address Tables", "false");
        println("Reconstruction Platform: disabled Create Address Tables analyzer to avoid AddressSet heap exhaustion.");
    }
}
