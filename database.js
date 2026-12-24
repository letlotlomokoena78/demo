import sql from "mssql";

function bindParameters(request, query, values = []) {
  const text = query.replace(/\$(\d+)/g, (_match, position) => {
    const value = values[Number(position) - 1];
    if (Array.isArray(value)) {
      if (!value.length) return "NULL";
      return value.map((_item, index) => `@p${position}_${index + 1}`).join(", ");
    }
    return `@p${position}`;
  });
  const usedParameters = new Set([...query.matchAll(/\$(\d+)/g)].map((match) => Number(match[1])));

  for (const position of usedParameters) {
    const value = values[position - 1];
    const bindValue = (name, parameterValue) => {
      if (parameterValue === null || parameterValue === undefined) {
        request.input(name, sql.NVarChar(sql.MAX), null);
      } else if (typeof parameterValue === "boolean") {
        request.input(name, sql.Bit, parameterValue);
      } else if (typeof parameterValue === "number") {
        request.input(name, Number.isInteger(parameterValue) ? sql.Int : sql.Float, parameterValue);
      } else if (parameterValue instanceof Date) {
        request.input(name, sql.DateTime2, parameterValue);
      } else if (Buffer.isBuffer(parameterValue)) {
        request.input(name, sql.VarBinary(sql.MAX), parameterValue);
      } else if (typeof parameterValue === "object") {
        request.input(name, sql.NVarChar(sql.MAX), JSON.stringify(parameterValue));
      } else {
        request.input(name, sql.NVarChar(sql.MAX), parameterValue);
      }
    };

    if (Array.isArray(value)) {
      value.forEach((item, index) => bindValue(`p${position}_${index + 1}`, item));
    } else {
      bindValue(`p${position}`, value);
    }
  }

  return text;
}

export function toSqlServer(query) {
  const parts = query.split(/('(?:''|[^'])*')/g);
  for (let index = 0; index < parts.length; index += 2) {
    parts[index] = parts[index]
      .replace(/\bnow\(\)/gi, "SYSUTCDATETIME()")
      .replace(/::(?:jsonb|varchar\[\]|varchar|text|int|bigint)\b/gi, "")
      .replace(/\btrue\b/gi, "1")
      .replace(/\bfalse\b/gi, "0")
      .replace(/\bcurrent_date\b/gi, "CONVERT(date, SYSUTCDATETIME())");
  }
  let text = parts.join("");
  const limit = text.match(/\s+LIMIT\s+(\d+)\s*$/i);
  if (limit) {
    text = text.replace(/\s+LIMIT\s+\d+\s*$/i, "");
    text = text.replace(/^(\s*SELECT\s+)/i, `$1TOP (${limit[1]}) `);
  }
  return text;
}

function normalizeResult(result) {
  const rows = (result.recordset || []).map((row) => {
    for (const key of ["items", "delivery_address", "advert_media_items", "details"]) {
      if (typeof row[key] === "string") {
        try {
          row[key] = JSON.parse(row[key]);
        } catch {
          // Leave non-JSON text unchanged.
        }
      }
    }
    return row;
  });

  return {
    rows,
    rowCount: rows.length || (result.rowsAffected || []).reduce((total, count) => total + count, 0),
    rowsAffected: result.rowsAffected || []
  };
}

export function createDatabase(config) {
  let poolPromise;

  async function getPool() {
    if (!poolPromise) {
      poolPromise = new sql.ConnectionPool({
        server: config.server,
        port: config.port,
        database: config.database,
        user: config.user,
        password: config.password,
        connectionTimeout: 5000,
        requestTimeout: 15000,
        options: {
          encrypt: config.encrypt,
          trustServerCertificate: config.trustServerCertificate
        },
        pool: { min: 0, max: 10, idleTimeoutMillis: 30000 }
      }).connect();
      poolPromise.catch(() => { poolPromise = undefined; });
    }
    return poolPromise;
  }

  return {
    async query(query, values) {
      const request = new sql.Request(await getPool());
      const text = bindParameters(request, toSqlServer(query), values);
      return normalizeResult(await request.query(text));
    },
    async connect() {
      const transaction = new sql.Transaction(await getPool());
      let state = "new";

      return {
        async query(query, values) {
          const command = query.trim().toUpperCase();
          if (command === "BEGIN") {
            await transaction.begin();
            state = "active";
            return { rows: [], rowCount: 0, rowsAffected: [] };
          }
          if (command === "COMMIT") {
            await transaction.commit();
            state = "finished";
            return { rows: [], rowCount: 0, rowsAffected: [] };
          }
          if (command === "ROLLBACK") {
            if (state === "active") await transaction.rollback();
            state = "finished";
            return { rows: [], rowCount: 0, rowsAffected: [] };
          }
          if (state !== "active") throw new Error("Database transaction has not begun.");

          const request = new sql.Request(transaction);
          const text = bindParameters(request, toSqlServer(query), values);
          return normalizeResult(await request.query(text));
        },
        release() {
          if (state === "active") {
            state = "finished";
            void transaction.rollback().catch(() => {});
          }
        }
      };
    },
    async end() {
      if (poolPromise) {
        const pool = await poolPromise;
        await pool.close();
        poolPromise = undefined;
      }
    }
  };
}