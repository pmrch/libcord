#include "http.h"
#include "platform.h"

#define ADDR "example.com"

int main(void) {
    init_sock_frame();

    connect_to_server(ADDR);
    destroy_sock_frame();

    return 0;
}
