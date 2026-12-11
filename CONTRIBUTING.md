# Contributing

silkroad-net keeps one behaviour in several languages. The rules that follow from that:

1. **The vectors are the specification.** Every implementation must pass every case in `vectors/`.
   A change in behaviour starts as a change to the vectors, then every language follows in the same
   pull request.
2. **Keep the APIs aligned.** Use the same concepts and names in each language (adjusted to that
   language's naming style), so the README can describe them once.
3. **No new dependencies** beyond the C++17 standard library and the .NET base class library.

## Build and test

C++ (Windows or Linux):

```
cmake -S cpp -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

.NET:

```
dotnet test dotnet/Silkroad.Net.sln -c Release
```

## Pull requests

Small, focused changes with a test or a vector case. Describe what changed on the wire, if anything.
Contributions are accepted under the MIT licence of this repository.
