#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <variant>
#include <fstream>

#include "injector/utility/exception.hpp"
#include "types.hpp"

namespace insomnia::injector
{
    class DllFile
    {
        public:

        static auto from_file(const std::filesystem::path& filename) -> DllFile
        {
            if (!std::filesystem::exists(filename))
                throw injector_exception("file not found");
            if (!is_valid_file(filename))
                throw injector_exception("invalid dll file");
            return { filename };
        }
        static auto from_memory(std::span<const std::uint8_t> data) -> DllFile 
        { 
            if (!is_valid_file(data))
                throw injector_exception("invalid dll file");

            return { std::vector<std::uint8_t>(data.begin(), data.end()) };
        }

        [[nodiscard]]
        auto is_memory_file() const -> bool { return std::holds_alternative<std::vector<std::uint8_t>>(file_); }
        [[nodiscard]]
        auto is_file() const -> bool
        {
          return std::holds_alternative<std::filesystem::path>(file_);
        }
        
        auto get_filepath() {
          return std::get<std::filesystem::path>(file_);
        }

        auto get_memory_data()
        {
          return std::span<const std::uint8_t>(std::get<std::vector<std::uint8_t>>(file_));
        }

        private:
        DllFile(std::string filename) : file_(std::move(filename)) {}
        DllFile(std::vector<std::uint8_t> data) : file_(std::move(data)) {}
        DllFile(std::filesystem::path path) : file_(std::move(path)) {}

        static auto is_valid_file(std::span<const std::uint8_t> data) -> bool
        {
            return data[0] == 'M' && data[1] == 'Z';
        }

        static auto is_valid_file(const std::filesystem::path& path) -> bool
        {
            std::array<std::uint8_t, 0x1000> data { 0 };
            if (!std::filesystem::exists(path))
                return false;
            std::ifstream file(path, std::ios::binary);
            file.read(reinterpret_cast<char*>(data.data()), data.size());
            return is_valid_file(data);
        }

        std::variant<std::vector<std::uint8_t>, std::filesystem::path> file_;
    };
}