#include "SentinelEngine.h"
#include <iostream>
#include <thread>
#include <chrono>

int main(int argc, char* argv[])
{
    SentinelEngine engine;

    // If argument "continuous" is passed → run infinite loop
    if (argc > 1 && std::string(argv[1]) == "continuous")
    {
        std::cout << "SentinelX Continuous Monitoring Started...\n";
        std::cout << "Press CTRL + C to stop.\n\n";

        while (true)
        {
            engine.runScan(SECURITY);
            std::this_thread::sleep_for(std::chrono::seconds(5));
        }
    }

    // Default = single scan mode (for UI)
    ScanResult result = engine.runScan(SECURITY);

    return 0;
}