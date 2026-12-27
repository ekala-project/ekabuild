//! Generates the `NixRemote` gRPC service (M7f WP16) from the vendored
//! nix-grpc-store proto (`proto/nix_remote.proto`, MIT), with protox, a
//! pure-Rust protobuf compiler, so no `protoc` is needed.

fn main() {
    println!("cargo:rerun-if-changed=proto/nix_remote.proto");
    let fds = match protox::compile(["proto/nix_remote.proto"], ["proto"]) {
        Ok(f) => f,
        Err(e) => panic!("compiling proto/nix_remote.proto: {e}"),
    };
    // No transport constructors on the client: the service has an rpc
    // named `Connect`, which would clash with `NixRemoteClient::connect`.
    if let Err(e) = tonic_prost_build::configure()
        .build_transport(false)
        .compile_fds(fds)
    {
        panic!("generating the NixRemote service: {e}");
    }
}
