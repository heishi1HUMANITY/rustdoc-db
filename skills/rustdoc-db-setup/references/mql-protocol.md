# RustDocDB Pure-CGI Wire Protocol & MQL Reference

## 1. HTTP Transport & Authentication

- **Endpoint**: `POST https://<host>/<path>/api/rustdb.cgi`
- **Headers**:
  - `Content-Type: application/json`
  - `X-API-Key: rk_admin_...` (or `rk_ro_...`), OR `X-Studio-Session: rk_sess_...`, OR `Authorization: Bearer <token>`
  - Fallback body fields (when proxies strip custom headers): `"api_key"` or `"session_token"`
- **Max Request Payload**: `1,048,576` bytes (1 MB)
- **Response Envelope**:

```json
{
  "ok": true,
  "action": "find",
  "plan": "IXSCAN(email)",
  "docs_examined": 1,
  "compute_ms": 0.0412,
  "result": { ... }
}
```

On failure (`ok: false`), returns `"code"` (`BAD_REQUEST`, `UNAUTHORIZED`, `FORBIDDEN`, `ALREADY_INITIALIZED`, `E11000_DUPLICATE_KEY`, `IO_ERROR`) and `"error"`.

## 2. All 21 Supported Actions

### Lifecycle & Studio Auth Actions

1. `studioStatus` (No key required, `LOCK_SH`): `{"action": "studioStatus"}` -> `{"initialized": bool, "engine": "..."}`
2. `studioSetup` (First-touch only when `!initialized`, `LOCK_EX`): `{"action": "studioSetup", "password": "...", "cors_origin": "*"}`
3. `studioLogin` (Password check via PBKDF2-HMAC-SHA256, `LOCK_EX`): `{"action": "studioLogin", "password": "..."}`
4. `studioLogout` (Admin key or session, `LOCK_EX`): `{"action": "studioLogout"}`
5. `studioUpdateSecurity` (Admin key or session, `LOCK_EX`): `{"action": "studioUpdateSecurity", "rotate_admin": false, "rotate_readonly": false, "allow_public_read": false, "cors_origin": "*", "new_password": "..."}`

### Read Actions (Admin key, Read-Only key, or anonymous when `allow_public_read: true`)

6. `ping`: `{"action": "ping"}`
7. `listCollections`: `{"action": "listCollections"}`
8. `find`: `{"action": "find", "collection": "users", "filter": {...}, "sort": {"score": -1}, "projection": {"name": 1}, "skip": 0, "limit": 100}`
9. `findOne`: `{"action": "findOne", "collection": "users", "filter": {...}, "sort": {...}, "projection": {...}}`
10. `count` / 11. `countDocuments`: `{"action": "countDocuments", "collection": "users", "filter": {...}}`
12. `aggregate`: `{"action": "aggregate", "collection": "users", "pipeline": [...]}`

### Write & DDL Actions (Admin key or active Studio session ONLY, `LOCK_EX`)

13. `insertOne`: `{"action": "insertOne", "collection": "users", "document": {...}}`
14. `insertMany`: `{"action": "insertMany", "collection": "users", "documents": [{...}, {...}]}`
15. `updateOne` / 16. `updateMany`: `{"action": "updateOne", "collection": "users", "filter": {...}, "update": {"$inc": {"visits": 1}}, "upsert": false}`
17. `deleteOne` / 18. `deleteMany`: `{"action": "deleteOne", "collection": "users", "filter": {...}}`
19. `createIndex`: `{"action": "createIndex", "collection": "users", "field": "email", "unique": true}`
20. `dropIndex`: `{"action": "dropIndex", "collection": "users", "field": "email"}`
21. `dropCollection`: `{"action": "dropCollection", "collection": "users"}`

## 3. MQL Operators Summary

- **Filters**: dot-notation (`"stats.level"`), implicit array-element match, `$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$exists`, `$type`, `$not`, `$and`, `$or`, `$nor`, `$regex` / `$contains` (`^`, `$`, `|`, `(?i)` / `"$options": "i"`), `$all`, `$size`, `$elemMatch`.
- **Updates**: `$set`, `$unset`, `$inc`, `$mul`, `$min`, `$max`, `$push` (`$each`), `$addToSet` (`$each`), `$pull`, `$pop`, `$rename`, `$currentDate`.
- **Aggregation Stages**: `$match`, `$project`, `$unwind`, `$group` (`$count`, `$sum`, `$avg`, `$min`, `$max`, `$first`, `$last`, `$push`, `$addToSet`), `$sort`, `$skip`, `$limit`, `$count`.
