//! Print the SHA-256 of every pact in the fixed exchange (doc/26 §9 test 14).
//! `tests-js/smoke.mjs` prints the same lines from the wasm build.
fn main() {
    for line in mesa_wasm::script::run() {
        println!("{line}");
    }
}
