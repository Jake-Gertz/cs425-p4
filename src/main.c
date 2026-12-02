#define _POSIX_C_SOURCE 200809L

#include "lab.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

#define READ_CHUNK 65536

static void usage(FILE *f)
{
  fprintf(f, "Usage: myapp [-s] <capture>\n"
             "\n"
             "  -s         print only the flow summary\n"
             "  <capture>  a pcap file of Ethernet frames\n");
}

/*
 * Reads a whole file into a malloc'd buffer. Reading in chunks instead of
 * using fseek/ftell works for any stream. Returns 0, or an errno value.
 */
static int read_file(const char *path, uint8_t **out, size_t *out_len)
{
  *out = NULL;
  *out_len = 0;

  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return errno;
  }

  uint8_t *buf = NULL;
  size_t len = 0;
  size_t cap = 0;
  int rc = 0;
  for (;;)
  {
    if (len == cap)
    {
      uint8_t *bigger = realloc(buf, cap + READ_CHUNK);
      if (bigger == NULL)
      {
        rc = ENOMEM;
        break;
      }
      buf = bigger;
      cap += READ_CHUNK;
    }
    size_t n = fread(buf + len, 1, cap - len, f);
    len += n;
    if (n == 0)
    {
      if (ferror(f))
      {
        rc = EIO;
      }
      break;
    }
  }
  fclose(f);

  if (rc != 0)
  {
    free(buf);
    return rc;
  }
  *out = buf;
  *out_len = len;
  return 0;
}

int main(int argc, char *argv[])
{
  // make leak runs the program with no arguments, so this must be a clean,
  // successful path
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    switch (opt)
    {
    case 's':
      summary_only = true;
      break;
    default:
      usage(stderr);
      return 1;
    }
  }
  if (optind != argc - 1)
  {
    usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  uint8_t *data = NULL;
  size_t len = 0;
  int rc = read_file(path, &data, &len);
  if (rc != 0)
  {
    fprintf(stderr, "myapp: %s: %s\n", path, strerror(rc));
    return 2;
  }

  int status = run_report(data, len, summary_only, stdout, stderr);
  free(data);
  return status;
}
