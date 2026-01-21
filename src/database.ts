import Database from 'better-sqlite3';

export interface QueryResult {
  columns: string[];
  rows: any[][];
  rowCount: number;
}

export class CyberTriageDatabase {
  private db: Database.Database;

  constructor(dbPath: string) {
    this.db = new Database(dbPath, { readonly: true });
    this.db.pragma('journal_mode = WAL');
  }

  /**
   * Execute a query and return results
   */
  query(sql: string, params: any[] = []): QueryResult {
    try {
      const stmt = this.db.prepare(sql);
      const rows = stmt.all(...params) as any[];
      
      // Get column names from first row or from statement
      const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
      
      // Convert rows to arrays
      const rowArrays = rows.map(row => 
        columns.map(col => row[col])
      );

      return {
        columns,
        rows: rowArrays,
        rowCount: rows.length
      };
    } catch (error) {
      throw new Error(`Database query failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  /**
   * Execute a query and return a single row
   */
  queryOne(sql: string, params: any[] = []): any | null {
    try {
      const stmt = this.db.prepare(sql);
      return stmt.get(...params) as any || null;
    } catch (error) {
      throw new Error(`Database query failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  /**
   * Check if database is accessible
   */
  healthCheck(): boolean {
    try {
      this.db.prepare('SELECT 1').get();
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Close database connection
   */
  close(): void {
    this.db.close();
  }
}
