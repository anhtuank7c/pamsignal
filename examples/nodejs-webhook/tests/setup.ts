/**
 * Runs before every test file (jest setupFilesAfterEnv): gives each test its
 * own empty event database through DB_PATH and turns the read-only API off
 * unless the test enables it, like the Python example's conftest.py.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const dirs: string[] = [];

// These hooks run before the test file's own afterEach, where a test may
// still close its database (Windows refuses to delete an open file), so the
// directories are removed at the start of the next test and at the end.
function cleanup(): void {
  while (dirs.length > 0) {
    fs.rmSync(dirs.pop()!, { recursive: true, force: true, maxRetries: 5 });
  }
}

beforeEach(() => {
  cleanup();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pamsignal-test-'));
  dirs.push(dir);
  process.env.DB_PATH = path.join(dir, 'events.db');
  delete process.env.API_TOKEN;
});

afterAll(() => {
  cleanup();
  delete process.env.DB_PATH;
});
