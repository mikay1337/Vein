#ifndef INSOMNIANEXT_CORE_PROCESS_INFO_HPP
#define INSOMNIANEXT_CORE_PROCESS_INFO_HPP

#include <InsomniaCore/external/phnt/phnt.h>

#include <memory>
#include <vector>

namespace Insomnia::injector
{
    
    class process_info
    {
        public:
        
        process_info();
         bool set_process(HANDLE process) noexcept;

        void* get_teb() noexcept;
        uint32_t get_thread_id() noexcept;
        bool is_thread_in_alertable_state() noexcept;
        bool is_thread_worker_thread() noexcept;
        bool set_thread(int) noexcept;
        bool first_thread() noexcept;
        bool next_thread() noexcept;
        bool get_thread_state(KTHREAD_STATE& state, KWAIT_REASON& reason) noexcept;

        [[nodiscard]] auto valid() const -> bool;
        [[nodiscard]] auto handle() const -> void*;

        private:
        bool refesh_Information() noexcept;

        private:
        HANDLE current_process_{nullptr};
        PSYSTEM_PROCESS_INFORMATION first_process_info_{nullptr};
        PSYSTEM_PROCESS_INFORMATION current_process_info_{nullptr};
        PSYSTEM_THREAD_INFORMATION current_thread_info_{nullptr};

        std::size_t current_thread_index_ = 0;
        std::vector<std::uint8_t> process_info_buffer_;
    };
}

#endif // INSOMNIANEXT_CORE_PROCESS_INFO_HPP