-- veilid.lua: a Wireshark dissector for Veilid's framing on port 5150 (plan §4.4.2).
--
--   UDP  an 8-byte fragment header (0x01, reserved, seq u16 BE, offset u16 BE, total u16 BE),
--        then the chunk. Offset 0 starts a message. QUIC (WebTransport) shares the port; its
--        first byte has a top bit set, and it goes to Wireshark's own QUIC dissector.
--   TCP  'V' 'L', a u16 little-endian length, then the message. Reassembled across segments.
--   ENV0 envelopes: magic, crypto kind, size, timestamp (µs), nonce, sender ID at 0x2A and
--        recipient ID at 0x4A, then the encrypted body and a signature. With a network key,
--        the nonce and both IDs are XORed with the same 32 bytes; this dissector un-XORs the
--        IDs with the bytes in the key file (vnet names --key recovers them from the wire).
--   RCP0 return receipts: shown by magic only.
--   BOOT direct bootstrap, in plain text: a request starts "BOOT" (or "B01T") then "B02T",
--        and the answer starts "B02T". Both are labelled BOOT. The network key doesn't apply.
--
-- The body is encrypted, so RPC operation types aren't visible; sizes and timing are.
--
-- Preferences (Edit > Preferences > Protocols > VEILID, or tshark -o):
--   veilid.nodes_file  node_id<TAB>vm<TAB>raw_hex lines (vnet names writes /run/vnet/nodes.tsv)
--   veilid.key_file    the key's 32 XOR bytes as hex (/run/vnet/netkey.xor)
--   veilid.port        5150
--
-- Load it with: tshark -X lua_script:veilid.lua ...   or copy it to Wireshark's plugins folder.

local veilid = Proto("veilid", "Veilid")

local f = {
  transport  = ProtoField.string("veilid.transport", "Transport"),
  kind       = ProtoField.string("veilid.kind", "Message kind"),
  frag_seq   = ProtoField.uint16("veilid.frag.seq", "Fragment sequence", base.DEC),
  frag_off   = ProtoField.uint16("veilid.frag.offset", "Fragment offset", base.DEC),
  frag_total = ProtoField.uint16("veilid.frag.total", "Message length", base.DEC),
  frag       = ProtoField.string("veilid.frag", "Fragment"),
  frame_len  = ProtoField.uint16("veilid.tcp.length", "Frame length", base.DEC),
  msg_len    = ProtoField.uint32("veilid.msg_len", "Message length", base.DEC),
  magic      = ProtoField.string("veilid.env.magic", "Magic"),
  crypto     = ProtoField.string("veilid.env.crypto_kind", "Crypto kind"),
  size       = ProtoField.uint16("veilid.env.size", "Envelope size", base.DEC),
  timestamp  = ProtoField.uint64("veilid.env.timestamp", "Timestamp (µs)", base.DEC),
  ts_abs     = ProtoField.absolute_time("veilid.env.time", "Time", base.UTC),
  nonce      = ProtoField.bytes("veilid.env.nonce", "Nonce (XORed with the key)"),
  sender_raw = ProtoField.bytes("veilid.env.sender_raw", "Sender field (as sent)"),
  rcpt_raw   = ProtoField.bytes("veilid.env.recipient_raw", "Recipient field (as sent)"),
  sender     = ProtoField.string("veilid.sender", "Sender ID"),
  recipient  = ProtoField.string("veilid.recipient", "Recipient ID"),
  src_name   = ProtoField.string("veilid.src_name", "Sender"),
  dst_name   = ProtoField.string("veilid.dst_name", "Recipient"),
  body       = ProtoField.bytes("veilid.env.body", "Encrypted body and signature"),
  chunk      = ProtoField.bytes("veilid.chunk", "Fragment data"),
}
veilid.fields = f

veilid.prefs.port = Pref.uint("Port", 5150, "Veilid's UDP and TCP port")
veilid.prefs.nodes_file = Pref.string("Nodes file", "/run/vnet/nodes.tsv", "node_id, vm name and raw hex, tab separated")
veilid.prefs.key_file = Pref.string("Key file", "/run/vnet/netkey.xor", "the network key's 32 XOR bytes as hex")

local ENV_SENDER, ENV_RECIPIENT, ENV_HEADER, ID_LEN = 0x2A, 0x4A, 0x6A, 32

-- Name map and key bytes, re-read every 30 s so a running capture picks up new nodes.
local names_by_hex, key_bytes, loaded_at = {}, nil, -1000

local function b64url(s)
  local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  local out, bits, nbits = {}, 0, 0
  for i = 1, #s do
    bits = bits * 256 + s:byte(i)
    nbits = nbits + 8
    while nbits >= 6 do
      nbits = nbits - 6
      local idx = math.floor(bits / 2 ^ nbits) % 64
      out[#out + 1] = alphabet:sub(idx + 1, idx + 1)
    end
    bits = bits % (2 ^ nbits)
  end
  if nbits > 0 then
    local idx = (bits * 2 ^ (6 - nbits)) % 64
    out[#out + 1] = alphabet:sub(idx + 1, idx + 1)
  end
  return table.concat(out)
end

local function from_hex(h)
  h = h:gsub("%s", "")
  if #h ~= ID_LEN * 2 or h:find("[^0-9a-fA-F]") then return nil end
  local t = {}
  for i = 1, #h, 2 do t[#t + 1] = tonumber(h:sub(i, i + 1), 16) end
  return t
end

local function reload()
  local now = os.time()
  if now - loaded_at < 30 then return end
  loaded_at = now
  local fresh = {}
  local fh = io.open(veilid.prefs.nodes_file, "r")
  if fh then
    for line in fh:lines() do
      if line:sub(1, 1) ~= "#" then
        local id, vm, raw = line:match("^([^\t]+)\t([^\t]+)\t?([0-9a-fA-F]*)")
        if id and vm and raw and #raw == ID_LEN * 2 then fresh[raw:lower()] = vm end
      end
    end
    fh:close()
  end
  names_by_hex = fresh
  key_bytes = nil
  local kh = io.open(veilid.prefs.key_file, "r")
  if kh then
    key_bytes = from_hex(kh:read("*a") or "")
    kh:close()
  end
end

-- Un-XOR an ID field and name it: the VM name if known, else a short base64url ID.
local function name_id(tvb_range)
  local raw = tvb_range:bytes()
  local plain, hex = {}, {}
  for i = 0, ID_LEN - 1 do
    local b = raw:get_index(i)
    if key_bytes then b = bit.bxor(b, key_bytes[i + 1]) end
    plain[#plain + 1] = string.char(b)
    hex[#hex + 1] = string.format("%02x", b)
  end
  local h = table.concat(hex)
  local id = "VLD0:" .. b64url(table.concat(plain))
  return id, names_by_hex[h] or id:sub(6, 11)
end

local function dissect_message(buf, pinfo, tree, transport)
  local magic = buf:len() >= 4 and buf(0, 4):string() or ""
  if magic == "ENV0" and buf:len() >= ENV_HEADER then
    local st = tree:add(veilid, buf(), "Envelope")
    st:add(f.kind, "ENV0")
    st:add(f.magic, buf(0, 4))
    st:add(f.crypto, buf(4, 4))
    st:add_le(f.size, buf(8, 2))
    local ts = buf(10, 8):le_uint64()
    st:add_le(f.timestamp, buf(10, 8))
    local secs = (ts / 1000000):tonumber()
    local usecs = (ts % 1000000):tonumber()
    st:add(f.ts_abs, buf(10, 8), NSTime.new(secs, usecs * 1000))
    st:add(f.nonce, buf(18, 24))
    st:add(f.sender_raw, buf(ENV_SENDER, ID_LEN))
    st:add(f.rcpt_raw, buf(ENV_RECIPIENT, ID_LEN))
    local sid, sname = name_id(buf(ENV_SENDER, ID_LEN))
    local rid, rname = name_id(buf(ENV_RECIPIENT, ID_LEN))
    st:add(f.sender, buf(ENV_SENDER, ID_LEN), sid)
    st:add(f.recipient, buf(ENV_RECIPIENT, ID_LEN), rid)
    st:add(f.src_name, buf(ENV_SENDER, ID_LEN), sname)
    st:add(f.dst_name, buf(ENV_RECIPIENT, ID_LEN), rname)
    if buf:len() > ENV_HEADER then st:add(f.body, buf(ENV_HEADER)) end
    return "ENV0", sname, rname
  elseif magic == "RCP0" then
    local st = tree:add(veilid, buf(), "Receipt")
    st:add(f.kind, "RCP0")
    st:add(f.magic, buf(0, 4))
    return "RCP0"
  elseif magic == "BOOT" or magic == "B01T" or magic == "B02T" then
    local st = tree:add(veilid, buf(), "Bootstrap")
    st:add(f.kind, "BOOT")
    st:add(f.magic, buf(0, 4))
    return "BOOT"
  end
  tree:add(f.kind, "data")
  return "data"
end

local function set_info(pinfo, transport, kind, sname, rname, len, frag)
  local s = transport .. " " .. kind
  if sname then s = s .. " " .. sname .. " → " .. rname end
  if len then s = s .. " " .. len .. " B" end
  if frag then s = s .. " frag " .. frag end
  local cur = tostring(pinfo.cols.info)
  if pinfo.cols.protocol and tostring(pinfo.cols.protocol) == "VEILID" and cur ~= "" then
    pinfo.cols.info:append("; " .. s)
  else
    pinfo.cols.protocol:set("VEILID")
    pinfo.cols.info:set(s)
  end
end

local quic = Dissector.get("quic")
local frag_sizes = {} -- "src>dst#seq" -> the chunk size of that message's full fragments

-- UDP: fragments, or QUIC for WebTransport.
local function dissect_udp(buf, pinfo, tree)
  reload()
  local len = buf:len()
  if len == 0 then return 0 end
  local first = buf(0, 1):uint()
  if first ~= 0x01 then
    if bit.band(first, 0xC0) ~= 0 and quic then
      -- QUIC (WebTransport): the post-dissector below labels it, here and on every later
      -- packet, after Wireshark's QUIC dissector claims the conversation.
      return quic:call(buf, pinfo, tree)
    end
    return 0
  end
  if len < 8 then return 0 end
  local t = tree:add(veilid, buf(), "Veilid UDP")
  t:add(f.transport, "UDP")
  local seq, off, total = buf(2, 2):uint(), buf(4, 2):uint(), buf(6, 2):uint()
  t:add(f.frag_seq, buf(2, 2))
  t:add(f.frag_off, buf(4, 2))
  t:add(f.frag_total, buf(6, 2))
  t:add(f.msg_len, buf(6, 2), total)
  local chunk = len - 8
  -- Veilid splits a message into chunks of (MTU - 8) bytes, so every fragment but the last is
  -- full-sized. The last one's index needs the size seen on an earlier fragment.
  local frag = nil
  if chunk < total then
    local key = tostring(pinfo.src) .. ">" .. tostring(pinfo.dst) .. "#" .. seq
    local size
    if off + chunk < total then
      size = chunk
      frag_sizes[key] = chunk
    else
      size = frag_sizes[key]
    end
    if size and size > 0 then
      frag = (math.floor(off / size) + 1) .. "/" .. math.ceil(total / size)
    else
      frag = "last"
    end
    t:add(f.frag, frag)
  end
  if off == 0 and chunk > 0 then
    local kind, sname, rname = dissect_message(buf(8):tvb(), pinfo, t, "UDP")
    set_info(pinfo, "UDP", kind, sname, rname, total, frag)
  else
    t:add(f.kind, "continuation")
    t:add(f.chunk, buf(8))
    set_info(pinfo, "UDP", "continuation", nil, nil, total, frag)
  end
  return len
end

-- TCP: VL frames, reassembled across segments.
local function tcp_pdu_len(buf, pinfo, offset)
  return buf(offset + 2, 2):le_uint() + 4
end

local function tcp_pdu(buf, pinfo, tree)
  local t = tree:add(veilid, buf(), "Veilid TCP frame")
  t:add(f.transport, "TCP")
  t:add_le(f.frame_len, buf(2, 2))
  local n = buf(2, 2):le_uint()
  t:add(f.msg_len, buf(2, 2), n)
  local kind, sname, rname = "data", nil, nil
  if n > 0 then kind, sname, rname = dissect_message(buf(4):tvb(), pinfo, t, "TCP") end
  set_info(pinfo, "TCP", kind, sname, rname, n, nil)
  return buf:len()
end

local http = Dissector.get("http")
local websocket = Dissector.get("websocket")
-- TCP connections that upgraded to WebSocket (the WS transport), by both ends.
local ws_conns = {}

local function conn_key(pinfo)
  local a = tostring(pinfo.src) .. "/" .. pinfo.src_port
  local b = tostring(pinfo.dst) .. "/" .. pinfo.dst_port
  if a < b then return a .. "|" .. b end
  return b .. "|" .. a
end

local function dissect_tcp(buf, pinfo, tree)
  reload()
  local key = conn_key(pinfo)
  if buf:len() >= 4 then
    local head = buf(0, 4):string()
    if (head == "GET " or head == "HTTP") and http then
      -- WS: the HTTP upgrade on path /ws. Its frames go to the WebSocket dissector, whose
      -- heuristic list includes dissect_ws below.
      if head == "GET " then ws_conns[key] = pinfo.number end
      local t = tree:add(veilid, buf(), "Veilid WS upgrade")
      t:add(f.transport, "WS")
      t:add(f.kind, "upgrade")
      return http:call(buf, pinfo, tree)
    end
  end
  if ws_conns[key] and ws_conns[key] < pinfo.number and websocket then
    return websocket:call(buf, pinfo, tree)
  end
  if buf:len() >= 2 and buf(0, 2):string() ~= "VL" then return 0 end
  dissect_tcp_pdus(buf, tree, 4, tcp_pdu_len, tcp_pdu)
  return buf:len()
end

-- WebSocket binary frames that carry an envelope (the WS transport).
local function dissect_ws(buf, pinfo, tree)
  if buf:len() < ENV_HEADER or buf(0, 4):string() ~= "ENV0" then return false end
  reload()
  local t = tree:add(veilid, buf(), "Veilid WS message")
  t:add(f.transport, "WS")
  t:add(f.msg_len, buf(), buf:len())
  local kind, sname, rname = dissect_message(buf, pinfo, t, "WS")
  set_info(pinfo, "WS", kind, sname, rname, buf:len(), nil)
  return true
end
veilid:register_heuristic("ws", dissect_ws)

-- Label QUIC on Veilid's port, whichever dissector Wireshark chose for the packet.
local veilid_quic = Proto("veilid_quic", "Veilid WebTransport")
local f_quic = Field.new("quic")
local f_udp_src, f_udp_dst = Field.new("udp.srcport"), Field.new("udp.dstport")
veilid_quic.dissector = function(buf, pinfo, tree)
  if not f_quic() then return end
  local sp, dp = f_udp_src(), f_udp_dst()
  local port = veilid.prefs.port
  if not sp or (sp.value ~= port and dp.value ~= port) then return end
  local t = tree:add(veilid, buf(), "Veilid WebTransport (QUIC, encrypted end to end)")
  t:add(f.transport, "QUIC")
  t:add(f.kind, "QUIC")
  t:add(f.msg_len, buf:len())
end
register_postdissector(veilid_quic)

-- One protocol for both transports; pinfo.port_type says which table called it.
local PT_TCP = 2
veilid.dissector = function(buf, pinfo, tree)
  if pinfo.port_type == PT_TCP then return dissect_tcp(buf, pinfo, tree) end
  return dissect_udp(buf, pinfo, tree)
end

local registered = nil
local function register_ports()
  local port = veilid.prefs.port
  local udp_table, tcp_table = DissectorTable.get("udp.port"), DissectorTable.get("tcp.port")
  if registered then
    udp_table:remove(registered, veilid)
    tcp_table:remove(registered, veilid)
  end
  udp_table:add(port, veilid)
  tcp_table:add(port, veilid)
  registered = port
end

function veilid.prefs_changed()
  loaded_at = -1000
  register_ports()
end

register_ports()
