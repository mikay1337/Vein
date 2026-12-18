#pragma once

#include <stdexcept>
#include <string>

namespace insomnia::injector
{
    class injector_exception : public std::runtime_error
    {
    public:
        injector_exception(const std::string& message) : std::runtime_error(message) {}
    };
}