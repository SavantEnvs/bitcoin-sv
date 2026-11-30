// P2P wire framing: CNetMessage::Read (CMessageHeader + msg_buffer streaming parsers:
// block_parser, blocktxn_parser, cmpctblock_parser, fixed_len_multi_parser, ...), exactly as
// CConnman feeds received socket bytes. Byte 0 picks the read chunk size; the rest is the
// wire stream (24-byte header with magic f9beb4d9 + command + length + checksum, then payload).
#include "fuzz_init.h"
#include "net/net_message.h"
#include "protocol.h"
#include "version.h"
#include "serialize.h"
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const Config& config = fuzz_init();
    if(size < 1) return 0;
    const size_t chunk = (data[0] % 64) + 1;
    data++; size--;
    // Keep the receive buffer small so msg_buffer never spills to disk-backed storage.
    CNetMessage msg{Params().NetMagic(), SER_NETWORK, INIT_PROTO_VERSION, 1u << 20};
    try
    {
        size_t pos = 0;
        while(pos < size && !msg.Complete())
        {
            const uint64_t n = msg.Read(config, reinterpret_cast<const char*>(data + pos),
                                        std::min(chunk, size - pos));
            if(n == 0) break;
            pos += n;
        }
        if(msg.Complete())
        {
            (void)msg.GetHeader().IsValid(config);
            (void)msg.GetMessageHash();
            (void)msg.GetTotalLength();
            msg_buffer& b = msg.GetData();
            std::vector<uint8_t> out(b.size());
            b.read(std::span<uint8_t>{out.data(), out.size()});
        }
    }
    catch(const std::exception&)
    {
    }
    return 0;
}
