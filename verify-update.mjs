import { createHash } from 'node:crypto'
import { createReadStream, readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { basename, resolve } from 'node:path'

const [manifest, installer, version] = process.argv.slice(2)
const { load } = createRequire(resolve('package.json'))('js-yaml')
const metadata = load(readFileSync(manifest, 'utf8'))
const name = basename(installer)
const file = metadata.files?.find(item => item.url === name)
const hash = createHash('sha512')
for await (const chunk of createReadStream(installer)) hash.update(chunk)
const digest = hash.digest('base64')
if (metadata.version !== version || file?.size !== statSync(installer).size || file.sha512 !== digest) {
  throw new Error('The updater manifest does not match the installer')
}
