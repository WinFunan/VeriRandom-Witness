using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Options;

namespace VeriRandom.Witness.Storage;

/// <summary>
///     Single-node SQLite store for receipt idempotency and the per-client proof-chain anchor.
///     The process must run with exactly one IIS worker process; scale-out needs SQL Server or
///     another store with row locks.
/// </summary>
public sealed class WitnessStore
{
    private readonly string _databasePath;
    private readonly string _connectionString;
    private readonly ILogger<WitnessStore> _logger;
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _clientGates =
        new(StringComparer.Ordinal);

    public WitnessStore(
        IOptions<WitnessOptions> options,
        IWebHostEnvironment environment,
        ILogger<WitnessStore> logger)
        : this(ResolveDatabasePath(options.Value.DatabasePath, environment.ContentRootPath), logger)
    {
    }

    /// <summary>Test/constructor injection convenience.</summary>
    public WitnessStore(string databasePath, ILogger<WitnessStore> logger)
    {
        _databasePath = Path.GetFullPath(databasePath);
        _logger = logger;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Default,
            Pooling = true
        }.ToString();
    }

    public void Initialize()
    {
        var directory = Path.GetDirectoryName(_databasePath);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        using var connection = Open();
        using (var wal = connection.CreateCommand())
        {
            wal.CommandText = "PRAGMA journal_mode=WAL;";
            wal.ExecuteScalar();
        }

        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS clients (
                client_id            TEXT PRIMARY KEY,
                head_index           INTEGER NOT NULL DEFAULT 0,
                head_hash            TEXT NOT NULL DEFAULT '',
                breaks               INTEGER NOT NULL DEFAULT 0,
                retained_from_index  INTEGER NOT NULL DEFAULT 0,
                updated_at           TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proofs (
                proof_id          TEXT PRIMARY KEY,
                client_id         TEXT NOT NULL,
                chain_index       INTEGER NULL,
                chain_hash        TEXT NULL,
                proof_hash        TEXT NOT NULL,
                receipt           TEXT NOT NULL,
                chain_status      TEXT NOT NULL,
                head_after_index  INTEGER NOT NULL,
                head_after_hash   TEXT NOT NULL,
                breaks_after      INTEGER NOT NULL,
                attested_at       TEXT NOT NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS ux_proofs_client_chain
                ON proofs(client_id, chain_index);
            CREATE INDEX IF NOT EXISTS ix_proofs_client
                ON proofs(client_id);

            CREATE TABLE IF NOT EXISTS own_clients (
                client_id            TEXT PRIMARY KEY,
                head_index           INTEGER NOT NULL DEFAULT 0,
                head_hash            TEXT NOT NULL DEFAULT '',
                breaks               INTEGER NOT NULL DEFAULT 0,
                retained_from_index  INTEGER NOT NULL DEFAULT 0,
                updated_at           TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS own_proofs (
                proof_id          TEXT PRIMARY KEY,
                client_id         TEXT NOT NULL,
                own_index         INTEGER NULL,
                own_hash          TEXT NOT NULL,
                up_chain_index    INTEGER NOT NULL,
                up_chain_hash     TEXT NOT NULL,
                up_proof_hash     TEXT NOT NULL,
                pulse_index       INTEGER NOT NULL,
                sequence          INTEGER NOT NULL,
                timestamp_token   TEXT NULL,
                receipt           TEXT NOT NULL,
                chain_status      TEXT NOT NULL,
                head_after_index  INTEGER NOT NULL,
                head_after_hash   TEXT NOT NULL,
                breaks_after      INTEGER NOT NULL,
                attested_at       TEXT NOT NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS ux_own_proofs_client_index
                ON own_proofs(client_id, own_index);
            CREATE INDEX IF NOT EXISTS ix_own_proofs_client
                ON own_proofs(client_id);

            CREATE TABLE IF NOT EXISTS archive_state (
                id              INTEGER PRIMARY KEY CHECK (id = 1),
                last_up_rowid   INTEGER NOT NULL DEFAULT 0,
                last_own_rowid  INTEGER NOT NULL DEFAULT 0,
                archived_bytes  INTEGER NOT NULL DEFAULT 0,
                updated_at      TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS archive_batches (
                batch_id         TEXT PRIMARY KEY,
                status           TEXT NOT NULL,
                up_from_rowid    INTEGER NOT NULL,
                up_to_rowid      INTEGER NOT NULL,
                own_from_rowid   INTEGER NOT NULL,
                own_to_rowid     INTEGER NOT NULL,
                manifest_key     TEXT NOT NULL,
                uploaded_bytes   INTEGER NOT NULL DEFAULT 0,
                created_at       TEXT NOT NULL,
                completed_at     TEXT NULL
            );

            CREATE TABLE IF NOT EXISTS online_draws (
                proof_id                 TEXT PRIMARY KEY,
                client_id                TEXT NOT NULL,
                status                   TEXT NOT NULL,
                request_hash             TEXT NOT NULL,
                input_hash               TEXT NOT NULL,
                audit_hash               TEXT NOT NULL,
                client_nonce             TEXT NOT NULL,
                server_nonce             TEXT NOT NULL,
                ticket_id                TEXT NOT NULL,
                zero_seed_request        TEXT NOT NULL,
                audit_payload            TEXT NOT NULL,
                context_json             TEXT NULL,
                algorithm_id             TEXT NOT NULL,
                algorithm_engine_version TEXT NOT NULL,
                algorithm_spec_id        TEXT NULL,
                algorithm_spec_hash      TEXT NULL,
                candidate_pool_commitment TEXT NULL,
                roster_digest            TEXT NULL,
                parent_proof_id          TEXT NULL,
                proof_json               TEXT NULL,
                lock_receipt             TEXT NULL,
                receipt                  TEXT NULL,
                created_at               TEXT NOT NULL,
                completed_at             TEXT NULL
            );

            CREATE INDEX IF NOT EXISTS ix_online_draws_client
                ON online_draws(client_id);
            """;
        command.ExecuteNonQuery();

        EnsureColumn(connection, "clients", "retained_from_index", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(connection, "own_clients", "retained_from_index", "INTEGER NOT NULL DEFAULT 0");

        using (var state = connection.CreateCommand())
        {
            state.CommandText = """
                INSERT OR IGNORE INTO archive_state (id, last_up_rowid, last_own_rowid, archived_bytes, updated_at)
                VALUES (1, 0, 0, 0, $updatedAt);
                """;
            state.Parameters.AddWithValue("$updatedAt", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
            state.ExecuteNonQuery();
        }

        _logger.LogInformation("Witness store initialized at {DatabasePath}.", _databasePath);
    }

    public void Ping()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1;";
        command.ExecuteScalar();
    }

    public async Task<AttestResult> AttestAsync(
        string clientId,
        DrawProof proof,
        string proofHash,
        string payloadHash,
        string auditPayloadHash,
        string keyId,
        Func<WitnessReceipt, string> signReceipt,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(signReceipt);

        var gate = _clientGates.GetOrAdd(clientId, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction();

            var existing = await FindProofAsync(connection, transaction, proof.ProofId, cancellationToken)
                .ConfigureAwait(false);
            if (existing is not null)
            {
                if (!string.Equals(existing.ProofHash, proofHash, StringComparison.Ordinal))
                {
                    throw new WitnessValidationException(
                        "proof_id_conflict",
                        "This ProofId already exists with different proof content.",
                        409);
                }

                return new AttestResult(
                    existing.Receipt,
                    keyId,
                    new WitnessChainAnchor
                    {
                        Status = "duplicate",
                        HeadIndex = existing.HeadAfterIndex,
                        HeadHash = existing.HeadAfterHash,
                        Breaks = existing.BreaksAfter
                    },
                    "duplicate");
            }

            var client = await FindClientAsync(connection, transaction, clientId, cancellationToken)
                .ConfigureAwait(false);

            var headIndex = client?.HeadIndex ?? 0;
            var headHash = client?.HeadHash ?? string.Empty;
            var breaks = client?.Breaks ?? 0;
            var chain = proof.Chain;
            var status = "unchained";
            WitnessChainAnchor? anchor = null;
            long? chainIndex = null;
            string? chainHash = null;

            if (chain is not null)
            {
                if (chain.Index <= 0)
                    throw new WitnessValidationException("chain_index_invalid", "chain.index must be positive.");

                var previousHash = chain.PrevHash ?? string.Empty;
                var selfHash = chain.SelfHash ?? string.Empty;
                chainIndex = chain.Index;
                chainHash = selfHash;

                var expected = WitnessChain.ComputeSelfHash(chain.Index, previousHash, proofHash);
                if (!CryptographicOperations.FixedTimeEquals(
                        System.Text.Encoding.ASCII.GetBytes(expected),
                        System.Text.Encoding.ASCII.GetBytes(selfHash)))
                {
                    throw new WitnessValidationException(
                        "chain_hash_mismatch",
                        "chain.selfHash does not match the submitted proof and previous hash.");
                }

                if (client is null)
                {
                    if (chain.Index == 1 && previousHash.Length == 0)
                    {
                        status = "genesis";
                    }
                    else
                    {
                        status = "gap";
                        breaks++;
                    }

                    headIndex = chain.Index;
                    headHash = selfHash;
                }
                else if (chain.Index > headIndex)
                {
                    if (chain.Index == headIndex + 1)
                    {
                        if (string.Equals(previousHash, headHash, StringComparison.Ordinal))
                        {
                            status = "continuous";
                        }
                        else
                        {
                            status = "broken";
                            breaks++;
                        }
                    }
                    else
                    {
                        status = "gap";
                        breaks++;
                    }

                    headIndex = chain.Index;
                    headHash = selfHash;
                }
                else if (chain.Index == headIndex)
                {
                    status = "conflict";
                    breaks++;
                }
                else
                {
                    status = "behind";
                    breaks++;
                }

                anchor = new WitnessChainAnchor
                {
                    Status = status,
                    HeadIndex = headIndex,
                    HeadHash = headHash,
                    Breaks = breaks
                };
            }

            var attestedAt = DateTimeOffset.UtcNow;
            var receipt = new WitnessReceipt
            {
                ProofId = proof.ProofId,
                InputHash = proof.InputHash,
                PayloadHash = payloadHash,
                AuditPayloadHash = auditPayloadHash,
                ProofHash = proofHash,
                CandidatePoolCommitment = proof.CandidatePoolCommitment,
                RosterDigest = proof.Context?.Roster?.Digest,
                AlgorithmSpecId = proof.AlgorithmSpecId,
                AlgorithmSpecHash = proof.AlgorithmSpecHash,
                Mode = proof.Mode,
                KeyId = keyId,
                AttestedAtUtc = attestedAt,
                Role = "server-replay"
            };

            var token = signReceipt(receipt);

            // A rebuilt or conflicting chain can claim a position the anchor already owns.
            // Keep those submissions for audit, but do not collide with the unique
            // (client_id, chain_index) constraint that protects accepted positions.
            var storedChainIndex = status is "behind" or "conflict" ? null : chainIndex;

            await InsertProofAsync(
                    connection,
                    transaction,
                    clientId,
                    proof,
                    storedChainIndex,
                    chainHash,
                    proofHash,
                    token,
                    status,
                    headIndex,
                    headHash,
                    breaks,
                    attestedAt,
                    cancellationToken)
                .ConfigureAwait(false);

            var headChanged = chain is not null &&
                              status is "genesis" or "continuous" or "gap" or "broken";
            var breaksChanged = chain is not null &&
                                status is "broken" or "gap" or "conflict" or "behind";

            if (headChanged || breaksChanged)
            {
                await UpsertClientAsync(
                        connection,
                        transaction,
                        clientId,
                        headIndex,
                        headHash,
                        breaks,
                        attestedAt,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);

            _logger.LogInformation(
                "Proof attested. ProofId={ProofId}, ClientId={ClientId}, ChainStatus={ChainStatus}, Head={HeadIndex}",
                proof.ProofId,
                clientId,
                status,
                headIndex);

            return new AttestResult(token, keyId, anchor, status);
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<OwnAttestResult> AttestOwnAsync(
        string clientId,
        OwnProof own,
        string ownChainHash,
        string keyId,
        Func<OwnWitnessReceipt, string> signReceipt,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(own);
        ArgumentNullException.ThrowIfNull(signReceipt);

        if (own.Up is null || own.Beacon is null || own.Chain is null)
            throw new WitnessValidationException("own_proof_incomplete", "own.up, own.beacon and own.chain are required.");

        var gate = _clientGates.GetOrAdd(clientId, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction();

            var existing = await FindOwnProofAsync(connection, transaction, own.ProofId, cancellationToken)
                .ConfigureAwait(false);
            if (existing is not null)
            {
                if (!string.Equals(existing.OwnHash, ownChainHash, StringComparison.Ordinal))
                {
                    throw new WitnessValidationException(
                        "own_proof_id_conflict",
                        "This ProofId already has a different Own proof.",
                        409);
                }

                return new OwnAttestResult(
                    existing.Receipt,
                    keyId,
                    new WitnessChainAnchor
                    {
                        Status = "duplicate",
                        HeadIndex = existing.HeadAfterIndex,
                        HeadHash = existing.HeadAfterHash,
                        Breaks = existing.BreaksAfter
                    },
                    "duplicate");
            }

            var up = await FindUpProofForOwnAsync(connection, transaction, clientId, own.ProofId, cancellationToken)
                .ConfigureAwait(false);
            if (up is null || up.ChainIndex is null || string.IsNullOrEmpty(up.ChainHash))
            {
                throw new WitnessValidationException(
                    "up_not_anchored",
                    "Attest the Up proof before submitting its Own proof.");
            }

            if (own.Up.ChainIndex != up.ChainIndex.Value
                || !string.Equals(own.Up.ChainHash, up.ChainHash, StringComparison.Ordinal)
                || !string.Equals(own.Up.ProofHash, up.ProofHash, StringComparison.Ordinal))
            {
                throw new WitnessValidationException(
                    "up_reference_mismatch",
                    "own.up does not match the anchored Up proof.");
            }

            var ownClient = await FindOwnClientAsync(connection, transaction, clientId, cancellationToken)
                .ConfigureAwait(false);

            var headIndex = ownClient?.HeadIndex ?? 0;
            var headHash = ownClient?.HeadHash ?? string.Empty;
            var breaks = ownClient?.Breaks ?? 0;
            var chain = own.Chain;
            var status = "genesis";
            long? ownIndex = null;

            if (chain.Index <= 0)
                throw new WitnessValidationException("own_chain_index_invalid", "own.chain.index must be positive.");

            var previousHash = chain.PrevHash ?? string.Empty;
            var selfHash = chain.SelfHash ?? string.Empty;
            var expected = WitnessOwnChain.ComputeSelfHash(
                chain.Index,
                previousHash,
                own.Up.ChainIndex,
                own.Up.ChainHash,
                own.Beacon.PulseIndex,
                own.Beacon.Sequence);

            if (!CryptographicOperations.FixedTimeEquals(
                    System.Text.Encoding.ASCII.GetBytes(expected),
                    System.Text.Encoding.ASCII.GetBytes(selfHash))
                || !string.Equals(selfHash, ownChainHash, StringComparison.Ordinal))
            {
                throw new WitnessValidationException(
                    "own_chain_hash_mismatch",
                    "own.chain.selfHash does not match the submitted Own proof.");
            }

            ownIndex = chain.Index;

            if (ownClient is null)
            {
                if (chain.Index == 1 && previousHash.Length == 0)
                {
                    status = "genesis";
                }
                else
                {
                    status = "gap";
                    breaks++;
                }

                headIndex = chain.Index;
                headHash = selfHash;
            }
            else if (chain.Index > headIndex)
            {
                if (chain.Index == headIndex + 1)
                {
                    if (string.Equals(previousHash, headHash, StringComparison.Ordinal))
                    {
                        status = "continuous";
                    }
                    else
                    {
                        status = "broken";
                        breaks++;
                    }
                }
                else
                {
                    status = "gap";
                    breaks++;
                }

                headIndex = chain.Index;
                headHash = selfHash;
            }
            else if (chain.Index == headIndex)
            {
                status = "conflict";
                breaks++;
            }
            else
            {
                status = "behind";
                breaks++;
            }

            var anchor = new WitnessChainAnchor
            {
                Status = status,
                HeadIndex = headIndex,
                HeadHash = headHash,
                Breaks = breaks
            };

            var attestedAt = DateTimeOffset.UtcNow;
            var receipt = new OwnWitnessReceipt
            {
                ProofId = own.ProofId,
                OwnChainHash = selfHash,
                UpChainHash = own.Up.ChainHash,
                UpProofHash = own.Up.ProofHash,
                PulseIndex = own.Beacon.PulseIndex,
                Sequence = own.Beacon.Sequence,
                KeyId = keyId,
                AttestedAtUtc = attestedAt,
                Role = "server-own-anchor"
            };

            var token = signReceipt(receipt);
            var storedOwnIndex = status is "behind" or "conflict" ? null : ownIndex;

            await InsertOwnProofAsync(
                    connection,
                    transaction,
                    clientId,
                    own,
                    storedOwnIndex,
                    selfHash,
                    token,
                    status,
                    headIndex,
                    headHash,
                    breaks,
                    attestedAt,
                    cancellationToken)
                .ConfigureAwait(false);

            var headChanged = status is "genesis" or "continuous" or "gap" or "broken";
            var breaksChanged = status is "broken" or "gap" or "conflict" or "behind";

            if (headChanged || breaksChanged)
            {
                await UpsertOwnClientAsync(
                        connection,
                        transaction,
                        clientId,
                        headIndex,
                        headHash,
                        breaks,
                        attestedAt,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);

            _logger.LogInformation(
                "Own proof anchored. ProofId={ProofId}, ClientId={ClientId}, ChainStatus={ChainStatus}, Head={HeadIndex}",
                own.ProofId,
                clientId,
                status,
                headIndex);

            return new OwnAttestResult(token, keyId, anchor, status);
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<ChainHeads> GetChainHeadsAsync(string clientId, CancellationToken cancellationToken)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        var up = await ReadUpHeadAsync(connection, transaction, clientId, cancellationToken).ConfigureAwait(false);
        var own = await ReadOwnHeadAsync(connection, transaction, clientId, cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new ChainHeads(up, own);
    }

    public async Task<OnlineDrawRecord?> GetOnlineDrawAsync(
        Guid proofId,
        CancellationToken cancellationToken)
    {
        using var connection = Open();
        return await FindOnlineDrawAsync(connection, null, proofId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    ///     Durably records the server nonce and ticket before the draw is computed. If the process dies
    ///     after this point, retrying the same ProofId reuses the stored entropy instead of drawing again.
    /// </summary>
    public async Task<OnlineDrawRecord> BeginOnlineDrawAsync(
        OnlineDrawRecord record,
        CancellationToken cancellationToken)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();

        var existing = await FindOnlineDrawAsync(connection, transaction, record.ProofId, cancellationToken)
            .ConfigureAwait(false);
        if (existing is not null)
        {
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return existing;
        }

        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO online_draws (
                    proof_id, client_id, status, request_hash, input_hash, audit_hash,
                    client_nonce, server_nonce, ticket_id, zero_seed_request, audit_payload,
                    context_json, algorithm_id, algorithm_engine_version, algorithm_spec_id,
                    algorithm_spec_hash, candidate_pool_commitment, roster_digest,
                    parent_proof_id, proof_json, lock_receipt, receipt, created_at, completed_at)
                VALUES (
                    $proofId, $clientId, $status, $requestHash, $inputHash, $auditHash,
                    $clientNonce, $serverNonce, $ticketId, $zeroSeedRequest, $auditPayload,
                    $contextJson, $algorithmId, $algorithmEngineVersion, $algorithmSpecId,
                    $algorithmSpecHash, $candidatePoolCommitment, $rosterDigest,
                    $parentProofId, NULL, NULL, NULL, $createdAt, NULL);
                """;
            command.Parameters.AddWithValue("$proofId", record.ProofId.ToString("D"));
            command.Parameters.AddWithValue("$clientId", record.ClientId);
            command.Parameters.AddWithValue("$status", record.Status);
            command.Parameters.AddWithValue("$requestHash", record.RequestHash);
            command.Parameters.AddWithValue("$inputHash", record.InputHash);
            command.Parameters.AddWithValue("$auditHash", record.AuditHash);
            command.Parameters.AddWithValue("$clientNonce", record.ClientNonce);
            command.Parameters.AddWithValue("$serverNonce", record.ServerNonce);
            command.Parameters.AddWithValue("$ticketId", record.TicketId);
            command.Parameters.AddWithValue("$zeroSeedRequest", record.ZeroSeedRequest);
            command.Parameters.AddWithValue("$auditPayload", record.AuditPayload);
            command.Parameters.AddWithValue("$contextJson", (object?)record.ContextJson ?? DBNull.Value);
            command.Parameters.AddWithValue("$algorithmId", record.AlgorithmId);
            command.Parameters.AddWithValue("$algorithmEngineVersion", record.AlgorithmEngineVersion);
            command.Parameters.AddWithValue("$algorithmSpecId", (object?)record.AlgorithmSpecId ?? DBNull.Value);
            command.Parameters.AddWithValue("$algorithmSpecHash", (object?)record.AlgorithmSpecHash ?? DBNull.Value);
            command.Parameters.AddWithValue("$candidatePoolCommitment", (object?)record.CandidatePoolCommitment ?? DBNull.Value);
            command.Parameters.AddWithValue("$rosterDigest", (object?)record.RosterDigest ?? DBNull.Value);
            command.Parameters.AddWithValue("$parentProofId", record.ParentProofId?.ToString("D") ?? (object)DBNull.Value);
            command.Parameters.AddWithValue("$createdAt", record.CreatedAt);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return record;
    }

    public async Task<OnlineDrawRecord> CompleteOnlineDrawAsync(
        Guid proofId,
        string proofJson,
        string lockReceipt,
        string receipt,
        CancellationToken cancellationToken)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();

        var existing = await FindOnlineDrawAsync(connection, transaction, proofId, cancellationToken)
            .ConfigureAwait(false);
        if (existing is null)
            throw new InvalidOperationException($"Online draw '{proofId:D}' does not exist.");

        if (string.Equals(existing.Status, "completed", StringComparison.Ordinal))
        {
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return existing;
        }

        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE online_draws
                SET status = 'completed',
                    proof_json = $proofJson,
                    lock_receipt = $lockReceipt,
                    receipt = $receipt,
                    completed_at = $completedAt
                WHERE proof_id = $proofId;
                """;
            command.Parameters.AddWithValue("$proofJson", proofJson);
            command.Parameters.AddWithValue("$lockReceipt", lockReceipt);
            command.Parameters.AddWithValue("$receipt", receipt);
            command.Parameters.AddWithValue("$completedAt", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
            command.Parameters.AddWithValue("$proofId", proofId.ToString("D"));
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        var completed = await FindOnlineDrawAsync(connection, transaction, proofId, cancellationToken)
            .ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return completed ?? throw new InvalidOperationException($"Online draw '{proofId:D}' disappeared after commit.");
    }

    public async Task<long> GetUnarchivedBytesAsync(
        long afterUpRowId,
        long afterOwnRowId,
        CancellationToken cancellationToken)
    {
        using var connection = Open();

        await using var upCommand = connection.CreateCommand();
        upCommand.CommandText = """
            SELECT COALESCE(SUM(
                length(proof_id) + length(client_id) + length(COALESCE(chain_hash, '')) +
                length(proof_hash) + length(receipt) + length(chain_status) +
                length(head_after_hash) + length(attested_at) + 128), 0)
            FROM proofs
            WHERE rowid > $afterRowId;
            """;
        upCommand.Parameters.AddWithValue("$afterRowId", afterUpRowId);
        var upBytes = Convert.ToInt64(
            await upCommand.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) ?? 0L);

        await using var ownCommand = connection.CreateCommand();
        ownCommand.CommandText = """
            SELECT COALESCE(SUM(
                length(proof_id) + length(client_id) + length(own_hash) +
                length(up_chain_hash) + length(up_proof_hash) +
                length(COALESCE(timestamp_token, '')) + length(receipt) +
                length(chain_status) + length(head_after_hash) + length(attested_at) + 160), 0)
            FROM own_proofs
            WHERE rowid > $afterRowId;
            """;
        ownCommand.Parameters.AddWithValue("$afterRowId", afterOwnRowId);
        var ownBytes = Convert.ToInt64(
            await ownCommand.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) ?? 0L);

        return upBytes + ownBytes;
    }

    public async Task<ArchiveProgress> GetArchiveProgressAsync(CancellationToken cancellationToken)
    {
        using var connection = Open();
        return await ReadArchiveProgressAsync(connection, cancellationToken).ConfigureAwait(false);
    }

    public async Task<ArchiveBatchState> BeginArchiveBatchAsync(
        string batchId,
        long upFromRowId,
        long upToRowId,
        long ownFromRowId,
        long ownToRowId,
        string manifestKey,
        CancellationToken cancellationToken)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();

        var existing = await FindArchiveBatchAsync(connection, transaction, batchId, cancellationToken)
            .ConfigureAwait(false);
        if (existing is not null)
        {
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return existing;
        }

        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO archive_batches (
                    batch_id, status, up_from_rowid, up_to_rowid, own_from_rowid, own_to_rowid,
                    manifest_key, uploaded_bytes, created_at, completed_at)
                VALUES ($batchId, 'uploading', $upFrom, $upTo, $ownFrom, $ownTo,
                        $manifestKey, 0, $createdAt, NULL);
                """;
            command.Parameters.AddWithValue("$batchId", batchId);
            command.Parameters.AddWithValue("$upFrom", upFromRowId);
            command.Parameters.AddWithValue("$upTo", upToRowId);
            command.Parameters.AddWithValue("$ownFrom", ownFromRowId);
            command.Parameters.AddWithValue("$ownTo", ownToRowId);
            command.Parameters.AddWithValue("$manifestKey", manifestKey);
            command.Parameters.AddWithValue("$createdAt", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new ArchiveBatchState(batchId, "uploading", 0);
    }

    /// <summary>
    ///     Atomically deletes the archived rows, advances retained floors, and records the
    ///     completed batch. Any interruption before COMMIT leaves the rows and progress intact;
    ///     a retry can re-upload the deterministic batch and commit again.
    /// </summary>
    public async Task<ArchiveProgress> CommitArchiveBatchAsync(
        string batchId,
        long upToRowId,
        long ownToRowId,
        long uploadedBytes,
        CancellationToken cancellationToken)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();

        var batch = await FindArchiveBatchAsync(connection, transaction, batchId, cancellationToken)
            .ConfigureAwait(false);
        if (batch is null)
            throw new InvalidOperationException($"Archive batch '{batchId}' does not exist.");
        if (string.Equals(batch.Status, "committed", StringComparison.Ordinal))
        {
            var current = await ReadArchiveProgressAsync(connection, cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return current;
        }

        var affectedUpClients = await ReadAffectedClientsAsync(
                connection, transaction, "proofs", upToRowId, cancellationToken)
            .ConfigureAwait(false);
        var affectedOwnClients = await ReadAffectedClientsAsync(
                connection, transaction, "own_proofs", ownToRowId, cancellationToken)
            .ConfigureAwait(false);

        await DeleteRowsAsync(connection, transaction, "proofs", upToRowId, cancellationToken)
            .ConfigureAwait(false);
        await DeleteRowsAsync(connection, transaction, "own_proofs", ownToRowId, cancellationToken)
            .ConfigureAwait(false);

        foreach (var clientId in affectedUpClients)
        {
            await UpdateRetainedFloorAsync(
                    connection,
                    transaction,
                    "proofs",
                    "clients",
                    "chain_index",
                    clientId,
                    upToRowId,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        foreach (var clientId in affectedOwnClients)
        {
            await UpdateRetainedFloorAsync(
                    connection,
                    transaction,
                    "own_proofs",
                    "own_clients",
                    "own_index",
                    clientId,
                    ownToRowId,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        var now = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE archive_state
                SET last_up_rowid = MAX(last_up_rowid, $upTo),
                    last_own_rowid = MAX(last_own_rowid, $ownTo),
                    archived_bytes = archived_bytes + $bytes,
                    updated_at = $updatedAt
                WHERE id = 1;
                """;
            command.Parameters.AddWithValue("$upTo", upToRowId);
            command.Parameters.AddWithValue("$ownTo", ownToRowId);
            command.Parameters.AddWithValue("$bytes", Math.Max(0, uploadedBytes));
            command.Parameters.AddWithValue("$updatedAt", now);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE archive_batches
                SET status = 'committed',
                    uploaded_bytes = $bytes,
                    completed_at = $completedAt
                WHERE batch_id = $batchId;
                """;
            command.Parameters.AddWithValue("$bytes", Math.Max(0, uploadedBytes));
            command.Parameters.AddWithValue("$completedAt", now);
            command.Parameters.AddWithValue("$batchId", batchId);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        var progress = await ReadArchiveProgressAsync(connection, cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return progress;
    }

    private static async Task<ArchiveProgress> ReadArchiveProgressAsync(
        SqliteConnection connection,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT last_up_rowid, last_own_rowid, archived_bytes
            FROM archive_state
            WHERE id = 1
            LIMIT 1;
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return new ArchiveProgress(0, 0, 0);

        return new ArchiveProgress(reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2));
    }

    private static async Task<ArchiveBatchState?> FindArchiveBatchAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string batchId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT status, uploaded_bytes
            FROM archive_batches
            WHERE batch_id = $batchId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$batchId", batchId);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new ArchiveBatchState(batchId, reader.GetString(0), reader.GetInt64(1));
    }

    private static async Task<List<string>> ReadAffectedClientsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string table,
        long rowIdCutoff,
        CancellationToken cancellationToken)
    {
        var safeTable = table switch
        {
            "proofs" => "proofs",
            "own_proofs" => "own_proofs",
            _ => throw new ArgumentOutOfRangeException(nameof(table))
        };

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = $"SELECT DISTINCT client_id FROM {safeTable} WHERE rowid <= $rowIdCutoff;";
        command.Parameters.AddWithValue("$rowIdCutoff", rowIdCutoff);

        var clients = new List<string>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            clients.Add(reader.GetString(0));

        return clients;
    }

    private static async Task DeleteRowsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string table,
        long rowIdCutoff,
        CancellationToken cancellationToken)
    {
        var safeTable = table switch
        {
            "proofs" => "proofs",
            "own_proofs" => "own_proofs",
            _ => throw new ArgumentOutOfRangeException(nameof(table))
        };

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        // Keep the current maximum rowid in the table. SQLite may reuse rowids after
        // the table becomes empty; retaining the top row keeps archive_state.last_*_rowid
        // monotonic and prevents a later row from silently landing below the archive floor.
        command.CommandText = $"""
            DELETE FROM {safeTable}
            WHERE rowid <= $rowIdCutoff
              AND rowid < (SELECT COALESCE(MAX(rowid), 0) FROM {safeTable});
            """;
        command.Parameters.AddWithValue("$rowIdCutoff", rowIdCutoff);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task UpdateRetainedFloorAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string proofTable,
        string clientTable,
        string indexColumn,
        string clientId,
        long rowIdCutoff,
        CancellationToken cancellationToken)
    {
        var safeProofTable = proofTable switch
        {
            "proofs" => "proofs",
            "own_proofs" => "own_proofs",
            _ => throw new ArgumentOutOfRangeException(nameof(proofTable))
        };
        var safeClientTable = clientTable switch
        {
            "clients" => "clients",
            "own_clients" => "own_clients",
            _ => throw new ArgumentOutOfRangeException(nameof(clientTable))
        };
        var safeIndexColumn = indexColumn switch
        {
            "chain_index" => "chain_index",
            "own_index" => "own_index",
            _ => throw new ArgumentOutOfRangeException(nameof(indexColumn))
        };

        long? archivedMaximumIndex;
        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = $"""
                SELECT MAX({safeIndexColumn})
                FROM {safeProofTable}
                WHERE client_id = $clientId
                  AND rowid <= $rowIdCutoff
                  AND {safeIndexColumn} IS NOT NULL;
                """;
            command.Parameters.AddWithValue("$clientId", clientId);
            command.Parameters.AddWithValue("$rowIdCutoff", rowIdCutoff);
            var scalar = await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            archivedMaximumIndex = scalar is null or DBNull ? null : Convert.ToInt64(scalar);
        }

        if (archivedMaximumIndex is null)
            return;

        long headIndex;
        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = $"SELECT head_index FROM {safeClientTable} WHERE client_id = $clientId LIMIT 1;";
            command.Parameters.AddWithValue("$clientId", clientId);
            var scalar = await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            if (scalar is null or DBNull)
                return;
            headIndex = Convert.ToInt64(scalar);
        }

        var floor = Math.Max(0, Math.Min(headIndex, archivedMaximumIndex.Value));

        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = $"""
            UPDATE {safeClientTable}
            SET retained_from_index = MAX(retained_from_index, $floor)
            WHERE client_id = $clientId;
            """;
        update.Parameters.AddWithValue("$floor", floor);
        update.Parameters.AddWithValue("$clientId", clientId);
        await update.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<ArchiveRows> ReadArchiveRowsAsync(
        long afterUpRowId,
        long afterOwnRowId,
        int limit,
        CancellationToken cancellationToken)
    {
        limit = Math.Clamp(limit, 1, 10_000);
        using var connection = Open();

        var up = await ReadUpArchiveRowsAsync(connection, afterUpRowId, limit, cancellationToken)
            .ConfigureAwait(false);
        var own = await ReadOwnArchiveRowsAsync(connection, afterOwnRowId, limit, cancellationToken)
            .ConfigureAwait(false);

        return new ArchiveRows(
            up,
            own,
            up.Count == 0 ? afterUpRowId : up[^1].RowId,
            own.Count == 0 ? afterOwnRowId : own[^1].RowId);
    }

    private static async Task<List<ArchivedUpProof>> ReadUpArchiveRowsAsync(
        SqliteConnection connection,
        long afterRowId,
        int limit,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT rowid, proof_id, client_id, chain_index, chain_hash, proof_hash,
                   receipt, chain_status, head_after_index, head_after_hash, breaks_after, attested_at
            FROM proofs
            WHERE rowid > $afterRowId
            ORDER BY rowid
            LIMIT $limit;
            """;
        command.Parameters.AddWithValue("$afterRowId", afterRowId);
        command.Parameters.AddWithValue("$limit", limit);

        var rows = new List<ArchivedUpProof>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            rows.Add(new ArchivedUpProof(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetInt64(3),
                reader.IsDBNull(4) ? null : reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6),
                reader.GetString(7),
                reader.GetInt64(8),
                reader.GetString(9),
                (int)reader.GetInt64(10),
                reader.GetString(11)));
        }

        return rows;
    }

    private static async Task<List<ArchivedOwnProof>> ReadOwnArchiveRowsAsync(
        SqliteConnection connection,
        long afterRowId,
        int limit,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT rowid, proof_id, client_id, own_index, own_hash,
                   up_chain_index, up_chain_hash, up_proof_hash,
                   pulse_index, sequence, timestamp_token, receipt, chain_status,
                   head_after_index, head_after_hash, breaks_after, attested_at
            FROM own_proofs
            WHERE rowid > $afterRowId
            ORDER BY rowid
            LIMIT $limit;
            """;
        command.Parameters.AddWithValue("$afterRowId", afterRowId);
        command.Parameters.AddWithValue("$limit", limit);

        var rows = new List<ArchivedOwnProof>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            rows.Add(new ArchivedOwnProof(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetInt64(3),
                reader.GetString(4),
                reader.GetInt64(5),
                reader.GetString(6),
                reader.GetString(7),
                reader.GetInt64(8),
                reader.GetInt64(9),
                reader.IsDBNull(10) ? null : reader.GetString(10),
                reader.GetString(11),
                reader.GetString(12),
                reader.GetInt64(13),
                reader.GetString(14),
                (int)reader.GetInt64(15),
                reader.GetString(16)));
        }

        return rows;
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;";
        command.ExecuteNonQuery();
        return connection;
    }

    private static async Task<OnlineDrawRecord?> FindOnlineDrawAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        Guid proofId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        if (transaction is not null)
            command.Transaction = transaction;
        command.CommandText = """
            SELECT proof_id, client_id, status, request_hash, input_hash, audit_hash,
                   client_nonce, server_nonce, ticket_id, zero_seed_request, audit_payload,
                   context_json, algorithm_id, algorithm_engine_version, algorithm_spec_id,
                   algorithm_spec_hash, candidate_pool_commitment, roster_digest,
                   parent_proof_id, created_at, proof_json, lock_receipt, receipt, completed_at
            FROM online_draws
            WHERE proof_id = $proofId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$proofId", proofId.ToString("D"));

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new OnlineDrawRecord(
            Guid.Parse(reader.GetString(0)),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            reader.GetString(5),
            reader.GetString(6),
            reader.GetString(7),
            reader.GetString(8),
            reader.GetString(9),
            reader.GetString(10),
            reader.IsDBNull(11) ? null : reader.GetString(11),
            reader.GetString(12),
            reader.GetString(13),
            reader.IsDBNull(14) ? null : reader.GetString(14),
            reader.IsDBNull(15) ? null : reader.GetString(15),
            reader.IsDBNull(16) ? null : reader.GetString(16),
            reader.IsDBNull(17) ? null : reader.GetString(17),
            reader.IsDBNull(18) ? null : Guid.Parse(reader.GetString(18)),
            reader.GetString(19),
            reader.IsDBNull(20) ? null : reader.GetString(20),
            reader.IsDBNull(21) ? null : reader.GetString(21),
            reader.IsDBNull(22) ? null : reader.GetString(22),
            reader.IsDBNull(23) ? null : reader.GetString(23));
    }

    private static async Task<StoredProof?> FindProofAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        Guid proofId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT proof_hash, receipt, head_after_index, head_after_hash, breaks_after
            FROM proofs
            WHERE proof_id = $proofId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$proofId", proofId.ToString("D"));

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new StoredProof(
            reader.GetString(0),
            reader.GetString(1),
            reader.GetInt64(2),
            reader.GetString(3),
            reader.GetInt32(4));
    }

    private static async Task<ClientChainState?> FindClientAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT head_index, head_hash, breaks
            FROM clients
            WHERE client_id = $clientId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$clientId", clientId);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new ClientChainState(
            reader.GetInt64(0),
            reader.GetString(1),
            reader.GetInt32(2));
    }

    private static async Task InsertProofAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        DrawProof proof,
        long? chainIndex,
        string? chainHash,
        string proofHash,
        string receipt,
        string chainStatus,
        long headAfterIndex,
        string headAfterHash,
        int breaksAfter,
        DateTimeOffset attestedAt,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO proofs (
                proof_id, client_id, chain_index, chain_hash, proof_hash, receipt,
                chain_status, head_after_index, head_after_hash, breaks_after, attested_at)
            VALUES (
                $proofId, $clientId, $chainIndex, $chainHash, $proofHash, $receipt,
                $chainStatus, $headAfterIndex, $headAfterHash, $breaksAfter, $attestedAt);
            """;
        command.Parameters.AddWithValue("$proofId", proof.ProofId.ToString("D"));
        command.Parameters.AddWithValue("$clientId", clientId);
        command.Parameters.AddWithValue("$chainIndex", (object?)chainIndex ?? DBNull.Value);
        command.Parameters.AddWithValue("$chainHash", (object?)chainHash ?? DBNull.Value);
        command.Parameters.AddWithValue("$proofHash", proofHash);
        command.Parameters.AddWithValue("$receipt", receipt);
        command.Parameters.AddWithValue("$chainStatus", chainStatus);
        command.Parameters.AddWithValue("$headAfterIndex", headAfterIndex);
        command.Parameters.AddWithValue("$headAfterHash", headAfterHash);
        command.Parameters.AddWithValue("$breaksAfter", breaksAfter);
        command.Parameters.AddWithValue("$attestedAt", attestedAt.ToString("O", CultureInfo.InvariantCulture));

        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task UpsertClientAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        long headIndex,
        string headHash,
        int breaks,
        DateTimeOffset updatedAt,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO clients (client_id, head_index, head_hash, breaks, updated_at)
            VALUES ($clientId, $headIndex, $headHash, $breaks, $updatedAt)
            ON CONFLICT(client_id) DO UPDATE SET
                head_index = excluded.head_index,
                head_hash = excluded.head_hash,
                breaks = excluded.breaks,
                updated_at = excluded.updated_at;
            """;
        command.Parameters.AddWithValue("$clientId", clientId);
        command.Parameters.AddWithValue("$headIndex", headIndex);
        command.Parameters.AddWithValue("$headHash", headHash);
        command.Parameters.AddWithValue("$breaks", breaks);
        command.Parameters.AddWithValue("$updatedAt", updatedAt.ToString("O", CultureInfo.InvariantCulture));

        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<StoredOwnProof?> FindOwnProofAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        Guid proofId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT own_hash, receipt, head_after_index, head_after_hash, breaks_after
            FROM own_proofs
            WHERE proof_id = $proofId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$proofId", proofId.ToString("D"));

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new StoredOwnProof(
            reader.GetString(0),
            reader.GetString(1),
            reader.GetInt64(2),
            reader.GetString(3),
            reader.GetInt32(4));
    }

    private static async Task<StoredUpProof?> FindUpProofForOwnAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        Guid proofId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT chain_index, chain_hash, proof_hash
            FROM proofs
            WHERE proof_id = $proofId AND client_id = $clientId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$proofId", proofId.ToString("D"));
        command.Parameters.AddWithValue("$clientId", clientId);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new StoredUpProof(
            reader.IsDBNull(0) ? null : reader.GetInt64(0),
            reader.IsDBNull(1) ? null : reader.GetString(1),
            reader.GetString(2));
    }

    private static async Task<OwnChainState?> FindOwnClientAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT head_index, head_hash, breaks
            FROM own_clients
            WHERE client_id = $clientId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$clientId", clientId);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new OwnChainState(
            reader.GetInt64(0),
            reader.GetString(1),
            reader.GetInt32(2));
    }

    private static async Task InsertOwnProofAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        OwnProof own,
        long? ownIndex,
        string ownHash,
        string receipt,
        string chainStatus,
        long headAfterIndex,
        string headAfterHash,
        int breaksAfter,
        DateTimeOffset attestedAt,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO own_proofs (
                proof_id, client_id, own_index, own_hash,
                up_chain_index, up_chain_hash, up_proof_hash,
                pulse_index, sequence, timestamp_token,
                receipt, chain_status, head_after_index, head_after_hash,
                breaks_after, attested_at)
            VALUES (
                $proofId, $clientId, $ownIndex, $ownHash,
                $upChainIndex, $upChainHash, $upProofHash,
                $pulseIndex, $sequence, $timestampToken,
                $receipt, $chainStatus, $headAfterIndex, $headAfterHash,
                $breaksAfter, $attestedAt);
            """;
        command.Parameters.AddWithValue("$proofId", own.ProofId.ToString("D"));
        command.Parameters.AddWithValue("$clientId", clientId);
        command.Parameters.AddWithValue("$ownIndex", (object?)ownIndex ?? DBNull.Value);
        command.Parameters.AddWithValue("$ownHash", ownHash);
        command.Parameters.AddWithValue("$upChainIndex", own.Up.ChainIndex);
        command.Parameters.AddWithValue("$upChainHash", own.Up.ChainHash);
        command.Parameters.AddWithValue("$upProofHash", own.Up.ProofHash);
        command.Parameters.AddWithValue("$pulseIndex", own.Beacon.PulseIndex);
        command.Parameters.AddWithValue("$sequence", own.Beacon.Sequence);
        command.Parameters.AddWithValue("$timestampToken", (object?)own.TimestampToken ?? DBNull.Value);
        command.Parameters.AddWithValue("$receipt", receipt);
        command.Parameters.AddWithValue("$chainStatus", chainStatus);
        command.Parameters.AddWithValue("$headAfterIndex", headAfterIndex);
        command.Parameters.AddWithValue("$headAfterHash", headAfterHash);
        command.Parameters.AddWithValue("$breaksAfter", breaksAfter);
        command.Parameters.AddWithValue("$attestedAt", attestedAt.ToString("O", CultureInfo.InvariantCulture));

        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task UpsertOwnClientAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        long headIndex,
        string headHash,
        int breaks,
        DateTimeOffset updatedAt,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO own_clients (client_id, head_index, head_hash, breaks, updated_at)
            VALUES ($clientId, $headIndex, $headHash, $breaks, $updatedAt)
            ON CONFLICT(client_id) DO UPDATE SET
                head_index = excluded.head_index,
                head_hash = excluded.head_hash,
                breaks = excluded.breaks,
                updated_at = excluded.updated_at;
            """;
        command.Parameters.AddWithValue("$clientId", clientId);
        command.Parameters.AddWithValue("$headIndex", headIndex);
        command.Parameters.AddWithValue("$headHash", headHash);
        command.Parameters.AddWithValue("$breaks", breaks);
        command.Parameters.AddWithValue("$updatedAt", updatedAt.ToString("O", CultureInfo.InvariantCulture));

        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<ChainHeadState?> ReadUpHeadAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT head_index, head_hash, breaks, retained_from_index, updated_at
            FROM clients
            WHERE client_id = $clientId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$clientId", clientId);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new ChainHeadState(
            reader.GetInt64(0),
            reader.GetString(1),
            reader.GetInt32(2),
            reader.GetInt64(3),
            TryParseTimestamp(reader.GetString(4)));
    }

    private static async Task<ChainHeadState?> ReadOwnHeadAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string clientId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT head_index, head_hash, breaks, retained_from_index, updated_at
            FROM own_clients
            WHERE client_id = $clientId
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$clientId", clientId);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            return null;

        return new ChainHeadState(
            reader.GetInt64(0),
            reader.GetString(1),
            reader.GetInt32(2),
            reader.GetInt64(3),
            TryParseTimestamp(reader.GetString(4)));
    }

    private static DateTimeOffset TryParseTimestamp(string value) =>
        DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out var parsed)
            ? parsed
            : default;

    private static void EnsureColumn(
        SqliteConnection connection,
        string table,
        string column,
        string definition)
    {
        using (var info = connection.CreateCommand())
        {
            info.CommandText = $"PRAGMA table_info(\"{table}\");";
            using var reader = info.ExecuteReader();
            while (reader.Read())
            {
                if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                    return;
            }
        }

        using var alter = connection.CreateCommand();
        alter.CommandText = $"ALTER TABLE \"{table}\" ADD COLUMN \"{column}\" {definition};";
        alter.ExecuteNonQuery();
    }

    private static string ResolveDatabasePath(string configuredPath, string contentRootPath) =>
        Path.GetFullPath(Path.IsPathRooted(configuredPath)
            ? configuredPath
            : Path.Combine(contentRootPath, configuredPath));

    private sealed record StoredProof(
        string ProofHash,
        string Receipt,
        long HeadAfterIndex,
        string HeadAfterHash,
        int BreaksAfter);

    private sealed record StoredOwnProof(
        string OwnHash,
        string Receipt,
        long HeadAfterIndex,
        string HeadAfterHash,
        int BreaksAfter);

    private sealed record StoredUpProof(
        long? ChainIndex,
        string? ChainHash,
        string ProofHash);

    private sealed record ClientChainState(long HeadIndex, string HeadHash, int Breaks);

    private sealed record OwnChainState(long HeadIndex, string HeadHash, int Breaks);
}
