#pragma once
#include <string>

struct ProcessInfo
{
    unsigned long pid;
    unsigned long parentPid;
    std::wstring name;
    unsigned long threadCount;

    int riskScore = 0;
    std::string riskLevel = "LOW";
};