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
void get_param_regs_formatted(struct user_regs_struct* regs, const int nr_params, char* params) {
    int param_regs[6] = {regs->rdi, regs->rsi, regs->rdx, regs->rcx, regs->r8, regs->r9};
    params[0] = '\0';
    char str[12];
    for(int i = 0; i < nr_params; i++) {
        if(i > 0) {
            strcat(params, ", ");
        }
        sprintf(str, "%d", param_regs[i]);
        strcat(params, str);
    }
}

void print_recursive_call(struct user_regs_struct* regs, const int nr_params) {
    char params[96];
    get_param_regs_formatted(regs, nr_params, params);
    printf("PRF::     entered recursive call with (%s)\n", params);
}

void print_initial_call(struct user_regs_struct *regs, const int nr_params, const int call_counter) {
    char params[96];
    //printf("num params: %d\n", nr_params);
    get_param_regs_formatted(regs, nr_params, params);
    printf("PRF:: run #%d called with (%s):\n",call_counter, params);
}

void run_tracer(pid_t child_pid, unsigned long addr, int nr_params, Elf64_Xword funct_size) {
    // TODO: Implement tracing logic

    int wait_status;
    struct user_regs_struct regs;
    wait(&wait_status);
    int call_counter = 1;
    unsigned long data = ptrace(PTRACE_PEEKTEXT, child_pid, addr, NULL);
    if((data & 0xff) == 0x55) {
        printf("PRF:: This function starts by pushing rbp\n");
    }//end of part b

    unsigned long data_trap = (data & 0xFFFFFFFFFFFFFF00) | 0xCC;
    ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, (void*)data_trap);
    ptrace(PTRACE_CONT, child_pid, NULL, NULL);
    wait(&wait_status);
    unsigned long target_ret_addr = 0;
    unsigned long orig_ret_data = 0;
    unsigned long target_rsp = 0;

    while(WIFSTOPPED(wait_status) != 0) { //from waitstatus.h: /* Nonzero if STATUS indicates the child is stopped.  */
        ptrace(PTRACE_GETREGS, child_pid, NULL, &regs);
        if (regs.rip - 1 == addr){
            //printf("entered our target func\n");
            unsigned long ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, regs.rsp, NULL);
            if(ret_addr > addr && ret_addr <= addr+funct_size) {
                print_recursive_call(&regs, nr_params);
            }
            else {
                unsigned long current_rbp = regs.rbp;
                while(current_rbp > 0) {
                    ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, current_rbp+8,NULL);
                    if(ret_addr > addr && ret_addr <= addr+funct_size) {
                        print_recursive_call(&regs, nr_params);
                        break;
                    }
                    long next_rbp = ptrace(PTRACE_PEEKTEXT, child_pid, current_rbp, NULL);
                    if (next_rbp == -1) break;
                    current_rbp = next_rbp;
                }
                if(current_rbp == 0) {
                    //printf("not recursive\n");
                    target_rsp = regs.rsp + 8;
                    target_ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)regs.rsp, NULL);
                    orig_ret_data = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)target_ret_addr, NULL);
                    unsigned long ret_trap = (orig_ret_data & 0xFFFFFFFFFFFFFF00) | 0xCC;
                    ptrace(PTRACE_POKETEXT, child_pid, (void*)target_ret_addr, (void*)ret_trap);
                    print_initial_call(&regs, nr_params, call_counter);
                    call_counter++;
                }
            }
            ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, (void*)data);
            regs.rip -= 1;
            ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);
            ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
            wait(&wait_status);
            ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, (void*)data_trap);
        }
        else if (regs.rip -1 == target_ret_addr) {
            //printf("catched trap\n");
            if(regs.rip - 1 == target_ret_addr && regs.rsp == target_rsp){
                //we know that we are returning from the outer call
                printf("PRF::   call to function returned with %d\n", regs.rax);
                ptrace(PTRACE_POKETEXT, child_pid, (void*)target_ret_addr, (void*)orig_ret_data);
                regs.rip--;
                ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);
                target_ret_addr = 0;
                ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
                wait(&wait_status);
            }
            else {
                ptrace(PTRACE_POKETEXT, child_pid, (void*)target_ret_addr, (void*)orig_ret_data);
                regs.rip--;
                ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);

                ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
                wait(&wait_status);

                unsigned long ret_trap = (orig_ret_data & 0xFFFFFFFFFFFFFF00) | 0xCC;
                ptrace(PTRACE_POKETEXT, child_pid, (void*)target_ret_addr, (void*)ret_trap);
            }
        }
        ptrace(PTRACE_CONT, child_pid, NULL, NULL);
        wait(&wait_status);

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
        printf("PRF:: symbol address is 0x%lX\n", addr);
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
