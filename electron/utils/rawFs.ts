import * as fs from 'node:fs';

const RAW_FS: typeof fs = (() => {
  try {
    return require('original-fs') as typeof fs;
  } catch {
    return fs;
  }
})();

export const getRawFs = (): typeof fs => RAW_FS;
