#!/usr/bin/env -S o//tool/net/redbean -i
-- live integration test for websocket client
-- connects to bluesky jetstream firehose
--
-- note: requires internet access and may fail in ci/offline environments
-- this is a manual integration test for real-world websocket usage

local ws = require 'websocket'

-- connect to jetstream
local url = "wss://jetstream2.us-east.bsky.network/subscribe?wantedCollections=app.bsky.feed.post"
print("connecting to jetstream...")
local conn, err = ws.connect(url)

if not conn then
  print("connection failed: " .. err)
  os.exit(1)
end

print("connected! receiving 10 messages...")

for i = 1, 10 do
  local msg, err = conn:recv()
  if not msg then
    print("recv failed: " .. err)
    conn:close()
    os.exit(1)
  end

  print(string.format("[%d] received %d bytes", i, #msg))

  -- optional: decode and print a sample
  if i == 1 then
    local json = DecodeJson(msg)
    if json then
      print("sample message structure:")
      print("  kind: " .. tostring(json.kind))
      print("  did: " .. tostring(json.did))
      if json.commit then
        print("  commit.collection: " .. tostring(json.commit.collection))
        print("  commit.operation: " .. tostring(json.commit.operation))
      end
    end
  end
end

conn:close()
print("test passed")
