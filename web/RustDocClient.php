<?php
declare(strict_types=1);

/**
 * RustDocClient - MongoDBライクに扱える PHP 8.x 用軽量クライアントSDK
 *
 * 使用例:
 *   require_once __DIR__ . '/RustDocClient.php';
 *   $db = new RustDocClient('https://example.com/rustdb/api/rustdb.cgi', 'rk_admin_...');
 *   $players = $db->collection('players');
 *   $players->insertOne(['name' => 'アリス', 'stats' => ['level' => 45]]);
 *   $docs = $players->find(['stats.level' => ['$gte' => 30]], ['sort' => ['stats.level' => -1]]);
 */
final class RustDocClient
{
    public function __construct(
        private readonly string $endpointUrl,
        private readonly string $apiKey,
        private readonly int $timeoutSeconds = 15,
    ) {}

    public function collection(string $name): RustDocCollection
    {
        return new RustDocCollection($this, $name);
    }

    public function ping(): array
    {
        return $this->command(['action' => 'ping']);
    }

    public function listCollections(): array
    {
        $res = $this->command(['action' => 'listCollections']);
        return $res['result']['collections'] ?? [];
    }

    public function command(array $payload): array
    {
        // Header がプロキシ等で削られる環境でも確実に通るようヘッダとJSON両方に付与可能
        $payloadWithKey = $payload;
        if (!isset($payloadWithKey['api_key']) && $this->apiKey !== '') {
            $payloadWithKey['api_key'] = $this->apiKey;
        }
        $json = json_encode($payloadWithKey, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($json === false) {
            throw new RuntimeException('Failed to encode request JSON');
        }

        if (function_exists('curl_init')) {
            $ch = curl_init($this->endpointUrl);
            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $json,
                CURLOPT_HTTPHEADER => [
                    'Content-Type: application/json',
                    'X-API-Key: ' . $this->apiKey,
                ],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => $this->timeoutSeconds,
            ]);
            $raw = curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err = curl_error($ch);
            curl_close($ch);
            if ($raw === false) {
                throw new RuntimeException("RustDocDB connection failed: {$err}");
            }
        } else {
            $ctx = stream_context_create([
                'http' => [
                    'method' => 'POST',
                    'header' => "Content-Type: application/json\r\nX-API-Key: {$this->apiKey}\r\n",
                    'content' => $json,
                    'timeout' => $this->timeoutSeconds,
                    'ignore_errors' => true,
                ],
            ]);
            $raw = @file_get_contents($this->endpointUrl, false, $ctx);
            $code = ($raw !== false) ? 200 : 0;
            if ($raw === false) {
                throw new RuntimeException('RustDocDB stream connection failed');
            }
        }

        $decoded = json_decode((string) $raw, true);
        if (!is_array($decoded)) {
            throw new RuntimeException("Invalid JSON from RustDocDB (HTTP {$code}): " . substr((string) $raw, 0, 200));
        }
        if (empty($decoded['ok'])) {
            throw new RuntimeException($decoded['error'] ?? "RustDocDB error (HTTP {$code})");
        }
        return $decoded;
    }
}

final class RustDocCollection
{
    public function __construct(
        private readonly RustDocClient $client,
        private readonly string $collection,
    ) {}

    private function encodeEmptyAsObject(array $arr): array|object
    {
        return $arr === [] ? new stdClass() : $arr;
    }

    public function insertOne(array $document): mixed
    {
        $res = $this->client->command([
            'action' => 'insertOne',
            'collection' => $this->collection,
            'document' => $this->encodeEmptyAsObject($document),
        ]);
        return $res['result']['inserted_id'] ?? null;
    }

    public function insertMany(array $documents): array
    {
        $res = $this->client->command([
            'action' => 'insertMany',
            'collection' => $this->collection,
            'documents' => array_values($documents),
        ]);
        return $res['result'] ?? [];
    }

    public function find(array $filter = [], array $options = []): array
    {
        $cmd = [
            'action' => 'find',
            'collection' => $this->collection,
            'filter' => $this->encodeEmptyAsObject($filter),
        ];
        if (isset($options['sort'])) {
            $cmd['sort'] = $this->encodeEmptyAsObject($options['sort']);
        }
        if (isset($options['projection'])) {
            $cmd['projection'] = $this->encodeEmptyAsObject($options['projection']);
        }
        if (isset($options['skip'])) {
            $cmd['skip'] = (int) $options['skip'];
        }
        if (isset($options['limit'])) {
            $cmd['limit'] = (int) $options['limit'];
        }
        $res = $this->client->command($cmd);
        return $res['result']['documents'] ?? [];
    }

    public function findOne(array $filter = [], array $options = []): ?array
    {
        $cmd = [
            'action' => 'findOne',
            'collection' => $this->collection,
            'filter' => $this->encodeEmptyAsObject($filter),
        ];
        if (isset($options['sort'])) {
            $cmd['sort'] = $this->encodeEmptyAsObject($options['sort']);
        }
        if (isset($options['projection'])) {
            $cmd['projection'] = $this->encodeEmptyAsObject($options['projection']);
        }
        $res = $this->client->command($cmd);
        return $res['result']['document'] ?? null;
    }

    public function countDocuments(array $filter = []): int
    {
        $res = $this->client->command([
            'action' => 'countDocuments',
            'collection' => $this->collection,
            'filter' => $this->encodeEmptyAsObject($filter),
        ]);
        return (int) ($res['result']['count'] ?? 0);
    }

    public function updateOne(array $filter, array $update, bool $upsert = false): array
    {
        $res = $this->client->command([
            'action' => 'updateOne',
            'collection' => $this->collection,
            'filter' => $this->encodeEmptyAsObject($filter),
            'update' => $this->encodeEmptyAsObject($update),
            'upsert' => $upsert,
        ]);
        return $res['result'] ?? [];
    }

    public function updateMany(array $filter, array $update, bool $upsert = false): array
    {
        $res = $this->client->command([
            'action' => 'updateMany',
            'collection' => $this->collection,
            'filter' => $this->encodeEmptyAsObject($filter),
            'update' => $this->encodeEmptyAsObject($update),
            'upsert' => $upsert,
        ]);
        return $res['result'] ?? [];
    }

    public function deleteOne(array $filter): int
    {
        $res = $this->client->command([
            'action' => 'deleteOne',
            'collection' => $this->collection,
            'filter' => $this->encodeEmptyAsObject($filter),
        ]);
        return (int) ($res['result']['deleted_count'] ?? 0);
    }

    public function deleteMany(array $filter): int
    {
        $res = $this->client->command([
            'action' => 'deleteMany',
            'collection' => $this->collection,
            'filter' => $this->encodeEmptyAsObject($filter),
        ]);
        return (int) ($res['result']['deleted_count'] ?? 0);
    }

    public function aggregate(array $pipeline): array
    {
        $res = $this->client->command([
            'action' => 'aggregate',
            'collection' => $this->collection,
            'pipeline' => array_values($pipeline),
        ]);
        return $res['result']['documents'] ?? [];
    }

    public function createIndex(string $field, bool $unique = false): array
    {
        $res = $this->client->command([
            'action' => 'createIndex',
            'collection' => $this->collection,
            'field' => $field,
            'unique' => $unique,
        ]);
        return $res['result'] ?? [];
    }

    public function drop(): bool
    {
        $res = $this->client->command([
            'action' => 'dropCollection',
            'collection' => $this->collection,
        ]);
        return (bool) ($res['result']['dropped'] ?? false);
    }
}
