#pragma once

#include <stdexcept>
#include <string>

namespace custom_firewall {

class Error : public std::runtime_error {
public:
    explicit Error(const std::string& message)
        : std::runtime_error(message)
    {
    }
};

class SystemError : public Error {
public:
    SystemError(const std::string& operation, int error_code);

    [[nodiscard]] int code() const noexcept { return code_; }

private:
    int code_;
};

class UnsupportedError : public Error {
public:
    explicit UnsupportedError(const std::string& message)
        : Error(message)
    {
    }
};

} // namespace custom_firewall

