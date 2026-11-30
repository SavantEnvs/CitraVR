// CIA container parser: header, certificate chain, ticket, TMD, meta + SMDH.
#include <cstdint>
#include <span>
#include "core/file_sys/cia_container.h"
#include "core/file_sys/ticket.h"
#include "core/file_sys/title_metadata.h"
#include "core/loader/loader.h"
#include "core/loader/smdh.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::span<const u8> in(data, size);
    {
        FileSys::CIAContainer cia;
        if (cia.Load(in) == Loader::ResultStatus::Success) {
            const auto& tmd = cia.GetTitleMetadata();
            (void)tmd.GetTitleID();
            (void)tmd.GetContentCount();
            (void)cia.GetTicket().GetTitleKey();
            (void)cia.GetTicket().HasRights(0);  // parses the ticket content index
            (void)cia.GetCoreVersion();
            (void)cia.GetContentOffset(0);
            (void)cia.GetTotalContentSize();
            if (const auto& smdh = cia.GetSMDH()) {
                (void)smdh->GetIcon(true);
                (void)smdh->GetShortTitle(Loader::SMDH::TitleLanguage::English);
            }
        }
    }
    {
        FileSys::TitleMetadata tmd;
        if (tmd.Load(in) == Loader::ResultStatus::Success) {
            for (u16 i = 0; i < tmd.GetContentCount(); ++i)
                (void)tmd.GetContentSizeByIndex(i);
        }
    }
    {
        FileSys::Ticket ticket;
        if (ticket.Load(in) == Loader::ResultStatus::Success) {
            (void)ticket.HasRights(0);
            (void)ticket.HasRights(300);
        }
    }
    (void)Loader::IsValidSMDH(in);
    return 0;
}
