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
                client_id   TEXT PRIMARY KEY,
                head_index  INTEGER NOT NULL DEFAULT 0,
                head_hash   TEXT NOT NULL DEFAULT '',
                breaks      INTEGER NOT NULL DEFAULT 0,
                updated_at  TEXT NOT NULL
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
            """;
        command.ExecuteNonQuery();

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

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;";
        command.ExecuteNonQuery();
        return connection;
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

    private sealed record ClientChainState(long HeadIndex, string HeadHash, int Breaks);
}
