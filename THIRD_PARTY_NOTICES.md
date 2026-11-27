# Third-party notices

This project links a small set of verification source files from the VeriRandom
fork of SecRandom:

- Repository: https://github.com/WinFunan/VeriRandom
- Pinned commit: `ede117e57f55fed33d07805d1713ecee35c050bc`
- License: GPL-3.0-only (see `LICENSE`)

The linked files are listed explicitly in
`src/VeriRandom.Witness.Kernel/VeriRandom.Witness.Kernel.csproj`:

- `SecRandom.Shared/Models/Verification/DrawProof.cs`
- `SecRandom.Shared/Models/Verification/DrawProofContext.cs`
- `SecRandom.Shared/Models/Verification/GateEvidence.cs`
- `SecRandom.Shared/Models/Verification/OwnProof.cs`
- `SecRandom.Shared/Models/Verification/VerificationDrawKind.cs`
- `SecRandom.Shared/Models/Verification/VerificationProofMode.cs`
- `SecRandom.Core/Models/Verification/AnonymizedAuditPayload.cs`
- `SecRandom.Core/Models/Verification/GateEvidenceSnapshot.cs`
- `SecRandom.Core/Models/Verification/VerificationAlgorithmProfile.cs`
- `SecRandom.Core/Models/Verification/VerificationCandidate.cs`
- `SecRandom.Core/Models/Verification/VerificationDrawInput.cs`
- `SecRandom.Core/Models/Verification/VerificationKernelResult.cs`
- `SecRandom.Core/Models/Verification/VerificationSamplingMode.cs`
- `SecRandom.Core/Services/Verification/GateReplay.cs`
- `SecRandom.Core/Services/Verification/IVerificationKernel.cs`
- `SecRandom.Core/Services/Verification/ManagedVerificationKernel.cs`
- `SecRandom.Core/Services/Verification/ProofConsistency.cs`
- `SecRandom.Core/Services/Verification/ProofReplayService.cs`
- `SecRandom.Core/Services/Verification/VerificationAlgorithmSpecification.cs`
- `SecRandom.Core/Services/Verification/VerificationChaCha20Random.cs`
- `SecRandom.Core/Services/Verification/VerificationWireCodec.cs`

These files are compiled into the witness service. If this service is
distributed, the GPLv3 source-offer and notice obligations apply to the
resulting binary. Running it as a private network service does not by itself
trigger GPLv3's source-distribution obligation, but the client application you
distribute is already GPLv3.

The test project also references **BouncyCastle.Cryptography** (MIT) to keep
the receipt contract tests independent of the host's Windows CNG provider.
BouncyCastle is a test-only dependency and is not part of the published
service.

The witness service references **AWSSDK.S3** (Apache-2.0) for the optional
Cloudflare R2 archive uploads.
