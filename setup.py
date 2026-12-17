from setuptools import find_packages, setup

setup(
    name="desolateos",
    version="2.1.0",
    description="Console OSINT & public reconnaissance toolkit by @desolateos",
    author="@desolateos",
    license="MIT",
    py_modules=["desolateos"],
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "requests>=2.28.0",
        "colorama>=0.4.6",
    ],
    extras_require={
        "phone": ["phonenumbers>=8.13.0"],
        "instagram": ["instaloader>=4.9.0"],
    },
    entry_points={
        "console_scripts": [
            "desolateos=desolateos:main",
        ],
    },
)
