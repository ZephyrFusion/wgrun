all: sockmark.bpf.o wgrun-daemon wgrun

sockmark.bpf.o: sockmark.bpf.c
	clang -O2 -g -target bpf -I/usr/include -c $< -o $@

wgrun-daemon: wgrun-daemon.c config.c config.h
	gcc -O2 -Wall -o $@ $< config.c -lbpf -lelf -lz

wgrun: wgrun.c
	gcc -O2 -Wall -o $@ $<

clean:
	rm -f sockmark.bpf.o wgrun-daemon wgrun
