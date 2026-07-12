#include <assert.h>
#include <elf.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/reg.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <syscall.h>
#include <unistd.h>

/*
 * Fork a child process and set it up for tracing.
 * Replaces the child's image with the target program.
 */
pid_t run_target(char* const argv[])
{
    pid_t pid = fork();
    if (pid > 0) {
        return pid;
    } else if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace");
            exit(1);
        }
        execv(argv[0], argv);
        exit(1);
    } else {
        perror("fork");
        exit(1);
    }
    return 0;
}

void* get_elf_content(const char* sym_name, const char* file_name)
{
    // Open ELF file for reading
    int elf_fd = open(file_name, O_RDONLY);
    if (elf_fd < 0) {
        perror("failed to open file");
        return NULL;
    }

    // Get file size
    struct stat elf_stats;
    int ret = fstat(elf_fd, &elf_stats);
    if (ret < 0) {
        perror("fstat failed");
        close(elf_fd);
        return NULL;
    }
    long file_size = elf_stats.st_size;

    // Allocate memory for the file content
    void* file_content = malloc(file_size);
    if (!file_content) {
        perror("malloc failed");
        close(elf_fd);
        return NULL;
    }

    // Read ELF file content into memory
    ret = read(elf_fd, file_content, file_size);
    if (ret < file_size) {
        perror("read failed or incomplete");
        free(file_content);
        close(elf_fd);
        return NULL;
    }
    close(elf_fd);
    return file_content;
}

unsigned long   parse_elf(const char* target_sym, void* file_contents, Elf64_Xword* func_size)
{
    // TODO: Look up target_sym address in the elf binary and return its virtual
    // address. Return 0 if not found.

    Elf64_Ehdr *header = (Elf64_Ehdr *)file_contents;
    Elf64_Off section_header_table_offset = header->e_shoff;
    Elf64_Shdr* section_header_table_start = (Elf64_Shdr *)((char*)file_contents+section_header_table_offset);
    Elf64_Shdr* sh_strtab_header = &section_header_table_start[header->e_shstrndx];
    char* sh_strtab = (char*)file_contents + sh_strtab_header->sh_offset;
    Elf64_Sym* symtab = NULL;
    char* strtab = NULL;
    int num_of_symbols = 0;
    for(int i = 0; i < header->e_shnum; i++) {
        Elf64_Shdr* section_entry = &section_header_table_start[i];
        int section_name_index = section_entry->sh_name;
        char* section_name = sh_strtab + section_name_index;
        if(strcmp(section_name, ".symtab") == 0) {
            symtab = (Elf64_Sym*)((char*)file_contents + section_entry->sh_offset);
            num_of_symbols = section_entry->sh_size / section_entry->sh_entsize;
        }
        if(strcmp(section_name, ".strtab") == 0) {
            strtab = (char*)file_contents + section_entry->sh_offset;
        }
    }
    for(int i = 0; i < num_of_symbols; i++) {
        Elf64_Sym* sym_entry = &symtab[i];
        int symbol_name_index = sym_entry->st_name;
        char* symbol_name = strtab + symbol_name_index;
        if(strcmp(symbol_name, target_sym) == 0) {
            *func_size = sym_entry->st_size;
            return sym_entry->st_value;
        }
    }

    return 0;
}

/*
 * Main debugger tracing loop.
 */
void run_tracer(pid_t child_pid, unsigned long addr, int nr_params, Elf64_Xword funct_size)
{
    // TODO: Implement tracing logic

    int wait_status;
    struct user_regs_struct regs;
    wait(&wait_status);
    unsigned long data = ptrace(PTRACE_PEEKTEXT, child_pid, addr, NULL);
    if((data & 0xff) == 0x55) {
        printf("PRF:: This function starts by pushing rbp\n");
    }
    //Part c
    unsigned long data_trap = (data & 0xFFFFFFFFFFFFFF00) | 0xCC;
    ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, (void*)data_trap);
    ptrace(PTRACE_CONT, child_pid, NULL, NULL);
    wait(&wait_status);
    ptrace(PTRACE_GETREGS, child_pid, NULL, &regs);
    unsigned long ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, regs.rsp, NULL);
    if(ret_addr > addr && ret_addr <= addr+funct_size) {
        print_recursive_call(&regs);
    }
    else {
        unsigned long current_rbp = regs.rbp;
        while(current_rbp > 0) {
            ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, current_rbp+8,NULL);
            if(ret_addr > addr && ret_addr <= addr+funct_size) {
                print_recursive_call(&regs);
                break;
            }
            current_rbp = ptrace(PTRACE_PEEKTEXT, child_pid, current_rbp, NULL);
        }
        //if exited then rbp=0 and we need to print the initial
        if(current_rbp) {
            
        }
    }

}

int main(int argc, char* const argv[])
{
    if (argc < 4) {
        printf("usage: <sym_name> <number of input params> <elf_path> "
               "[optional input params for elf file]\n");
        return 0;
    }

    const char* sym_name  = argv[1];
    int nr_params         = strtol(argv[2], NULL, 10);
    const char* file_name = argv[3];

    // Put file content into memory for parsing
    void* file_content = get_elf_content(sym_name, file_name);

    // Find the symbol address
    Elf64_Xword func_size;
    unsigned long addr = parse_elf(sym_name, file_content, &func_size);

    // Free the allocated memory
    free(file_content);

    // TODO: check if symbol was found
    if(addr) {//if addr > 0 then symbol was found
        printf("PRF:: symbol address is %#lX\n", addr);
    }

    else {
        printf("PRF:: symbol not found\n");
        return 1;
    }
    // Launch the target program
    pid_t child_pid = run_target(argv + 3);

    // Run the tracer
    run_tracer(child_pid, addr, nr_params, func_size);

    return 0;
}
