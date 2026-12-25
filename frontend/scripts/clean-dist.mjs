// Remove the previous Vite build output before building.
// On some Windows/workspace mounts Vite's recursive fs.rmSync(emptyOutDir)
// silently leaves stale hashed chunks behind (21 index-*.js accumulated),
// bloating the release zip.  Removing files one by one works everywhere.
import fs from 'node:fs';
import path from 'node:path';

const dist = path.resolve(process.cwd(), 'dist');
if (fs.existsSync(dist)) {
  for (const entry of fs.readdirSync(dist)) {
    const full = path.join(dist, entry);
    const st = fs.lstatSync(full);
    if (st.isDirectory()) {
      for (const child of fs.readdirSync(full)) {
        const cf = path.join(full, child);
        const cst = fs.lstatSync(cf);
        if (cst.isDirectory()) fs.rmSync(cf, { recursive: true, force: true });
        else fs.unlinkSync(cf);
      }
      try { fs.rmdirSync(full); } catch { /* leave non-empty dirs */ }
    } else {
      fs.unlinkSync(full);
    }
  }
}
