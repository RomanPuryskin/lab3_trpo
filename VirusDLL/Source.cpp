
#include <Windows.h>
#include <winerror.h>
#include <psapi.h>

// программа - имитация зараженной dll


// выведем модальное окно с кнопкой ОК и текстом BOOM!
// так же с помощью GetModuleBaseNameA получим процесс, который заражен этой dll и выведем его в модальном окне
void Attack()
{
    char szProcessName[128];
    GetModuleBaseNameA(GetCurrentProcess(), NULL, szProcessName, sizeof(szProcessName));
    MessageBoxA(NULL, "BOOM!", szProcessName, MB_OK);
}

// точка входа DLL
BOOL WINAPI DllMain(
    HINSTANCE hinstDLL,  // хэндл экземпляра DLL в определенном процессе
    DWORD fdwReason,     // причина для вызова
    LPVOID lpvReserved)  // меняется от причины вызова 
{
    switch (fdwReason)
    {
    case DLL_PROCESS_ATTACH:
        // вызывается 1 раз на процесс в момент когда DLL внедрена в пространство процесса
        Attack();
        break;

    case DLL_THREAD_ATTACH:
        // вызывается, когда в процессе где уже загружена DLL создается новыц поток
        break;

    case DLL_THREAD_DETACH:
        // зеркально, при штатном завершнеии потока
        break;

    case DLL_PROCESS_DETACH:
        // очистка процесса, освобождение ресурсов
        if (lpvReserved != nullptr)
        {
            // процесс целиком завершается, очистку делать не нужно
            break;
        }

        break;
    }
    return TRUE;
}