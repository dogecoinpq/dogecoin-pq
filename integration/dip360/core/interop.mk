# Load after the configured Core src/Makefile. Reuse its flags and libraries.
.PHONY: dip360-interop
dip360-interop:
	$(CXX) $(DEFS) $(DEFAULT_INCLUDES) $(dogecoind_CPPFLAGS) $(CPPFLAGS) $(dogecoind_CXXFLAGS) $(CXXFLAGS) -c "$(INTEROP_SRC)" -o dip360-interop.o
	$(dogecoind_LINK) dip360-interop.o $(dogecoind_LDADD) $(LIBS)
