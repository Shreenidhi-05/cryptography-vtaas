fn main() {
    // Compiles methods/guest for the RISC Zero zkVM and generates
    // VTAAS_GUEST_ELF and VTAAS_GUEST_ID (the method ID / image ID).
    risc0_build::embed_methods();
}
