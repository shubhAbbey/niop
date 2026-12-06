/**
 * Product-agnostic persistence ports. Implementations may use in-memory,
 * SQLite, PostgreSQL, DynamoDB or another suitable store. Business packages
 * must depend on these interfaces, never a concrete database client.
 */
export interface KeyValueStore {
  get<T>(namespace: string, key: string): Promise<T | undefined>;
  put<T>(namespace: string, key: string, value: T): Promise<void>;
  delete(namespace: string, key: string): Promise<void>;
}
export class InMemoryKeyValueStore implements KeyValueStore {
  private readonly data = new Map<string, unknown>();
  async get<T>(namespace: string, key: string): Promise<T | undefined> {
    return this.data.get(`${namespace}:${key}`) as T | undefined;
  }
  async put<T>(namespace: string, key: string, value: T): Promise<void> {
    this.data.set(`${namespace}:${key}`, structuredClone(value));
  }
  async delete(namespace: string, key: string): Promise<void> {
    this.data.delete(`${namespace}:${key}`);
  }
}
