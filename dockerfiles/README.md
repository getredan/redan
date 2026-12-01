# Agent images

`redan run` builds these when an agent's image is missing. Each directory
pins what goes in: the base image by digest, Node.js by version and
checksum, and the agent with its dependencies through `package-lock.json`.
To update an agent, change its version in `package.json` and run
`npm install --package-lock-only --ignore-scripts` in its directory.

You can also build one by hand:

```bash
redan image import claude-code --dockerfile dockerfiles/claude-code/Dockerfile
```

Then run:

```bash
redan exec --image claude-code -i \
  --secret "ANTHROPIC_API_KEY=sk-ant-...:api.anthropic.com" \
  --mount /path/to/project \
  -- claude
```
